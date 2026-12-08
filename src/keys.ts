/**
 * Key sets: the leaf public keys of one vault and epoch, the Merkle tree over them, signing with a leaf.
 * `leafRange` lets a caller split key generation across workers; `keySetFromLeaves` joins the parts.
 */
import { keyContext } from './encoding.js';
import { type Bytes, buildTree, leafPublic, proofOf, sign } from './wots.js';

/** Leaves per key set (tree depth 10). */
export const LEAF_COUNT = 1024;
export const TREE_DEPTH = 10;

export interface KeySetScope {
  chainId: bigint | number;
  vault: string;
  epoch: bigint | number;
}

/** Public keys of leaves [from, to). */
export function leafRange(
  seed: Bytes,
  scope: KeySetScope,
  from: number,
  to: number,
  onLeaf?: (done: number) => void,
): Bytes[] {
  if (from < 0 || to > LEAF_COUNT || from > to) throw new Error('bad leaf range');
  const ctx = keyContext(scope.chainId, scope.vault, scope.epoch);
  const out: Bytes[] = [];
  for (let i = from; i < to; i++) {
    out.push(leafPublic(seed, ctx, i));
    onLeaf?.(i - from + 1);
  }
  return out;
}

export interface KeySet {
  scope: KeySetScope;
  root: Bytes;
  levels: Bytes[][];
}

export function keySetFromLeaves(scope: KeySetScope, leaves: Bytes[]): KeySet {
  if (leaves.length !== LEAF_COUNT) throw new Error(`expected ${LEAF_COUNT} leaves`);
  const levels = buildTree(leaves);
  const root = (levels[levels.length - 1] as Bytes[])[0] as Bytes;
  return { scope, root, levels };
}

/** All leaves in one thread. */
export function buildKeySet(seed: Bytes, scope: KeySetScope, onLeaf?: (done: number) => void): KeySet {
  return keySetFromLeaves(scope, leafRange(seed, scope, 0, LEAF_COUNT, onLeaf));
}

export interface LeafSignature {
  leaf: number;
  sig: Bytes[];
  proof: Bytes[];
}

/**
 * Signs `digest` with `leaf`. A leaf is spent once it signs: callers must never sign a second, different digest
 * with the same leaf (see SPEC.md, "Leaf use").
 */
export function signWithLeaf(seed: Bytes, keys: KeySet, leaf: number, digest: Bytes): LeafSignature {
  if (!Number.isInteger(leaf) || leaf < 0 || leaf >= LEAF_COUNT) throw new Error('bad leaf');
  const ctx = keyContext(keys.scope.chainId, keys.scope.vault, keys.scope.epoch);
  return { leaf, sig: sign(seed, ctx, leaf, digest), proof: proofOf(keys.levels, leaf) };
}
