// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title WotsVerifierLib
/// @notice Verifies a Winternitz one-time signature (keccak256, w = 16, 67 chains) and the Merkle proof of its
///         one-time key against a root. Byte layouts are defined in SPEC.md and mirrored by the TypeScript library.
/// @dev A signature is 67 words: chain i starts at the secret's position `d_i` (the i-th base-16 digit of the
///      digest, then three checksum digits) and the verifier hashes it forward to position 15. Step p -> p + 1 is
///      keccak256(ctx ‖ word(leaf << 32 | chain << 8 | p) ‖ x). The leaf hash is
///      keccak256(ctx ‖ word(1 << 248 | leaf << 32) ‖ end_0 ‖ … ‖ end_66); tree nodes are keccak256(left ‖ right),
///      with the leaf index bits choosing the side, lowest bit first.
library WotsVerifierLib {
    uint256 internal constant LEN = 67;
    uint256 internal constant MAX_DIGIT = 15;

    /// @notice The root that `sig` and `proof` lead to for `digest` at `leaf` under the key context `ctx`.
    /// @dev Reverts on a malformed signature length or a leaf index the proof cannot hold.
    function recoverRoot(bytes32 ctx, uint256 leaf, bytes32 digest, bytes32[] calldata sig, bytes32[] calldata proof)
        internal
        pure
        returns (bytes32 h)
    {
        require(sig.length == LEN, "WOTS: sig length");
        require(proof.length <= 32 && leaf >> proof.length == 0, "WOTS: leaf");
        assembly ("memory-safe") {
            // chain buffer: [ctx][tweak][x]; leaf buffer right after it: [ctx][leaf tweak][end_0 .. end_66]
            let buf := mload(0x40)
            let lb := add(buf, 96)
            mstore(buf, ctx)
            mstore(lb, ctx)
            mstore(add(lb, 32), or(shl(248, 1), shl(32, leaf)))
            let leafTweak := shl(32, leaf)
            let csum := 0
            for { let i := 0 } lt(i, LEN) { i := add(i, 1) } {
                let d
                switch lt(i, 64)
                case 1 {
                    d := and(shr(sub(252, mul(i, 4)), digest), 0xf)
                    csum := add(csum, sub(MAX_DIGIT, d))
                }
                default { d := and(shr(mul(sub(66, i), 4), csum), 0xf) }
                let x := calldataload(add(sig.offset, mul(i, 32)))
                let tw := or(leafTweak, shl(8, i))
                for { let p := d } lt(p, MAX_DIGIT) { p := add(p, 1) } {
                    mstore(add(buf, 32), or(tw, p))
                    mstore(add(buf, 64), x)
                    x := keccak256(buf, 96)
                }
                mstore(add(lb, add(64, mul(i, 32))), x)
            }
            h := keccak256(lb, add(64, mul(LEN, 32)))
            let idx := leaf
            for { let j := 0 } lt(j, proof.length) { j := add(j, 1) } {
                let sib := calldataload(add(proof.offset, mul(j, 32)))
                switch and(idx, 1)
                case 0 {
                    mstore(0x00, h)
                    mstore(0x20, sib)
                }
                default {
                    mstore(0x00, sib)
                    mstore(0x20, h)
                }
                h := keccak256(0x00, 0x40)
                idx := shr(1, idx)
            }
        }
    }

    function verify(
        bytes32 root,
        bytes32 ctx,
        uint256 leaf,
        bytes32 digest,
        bytes32[] calldata sig,
        bytes32[] calldata proof
    ) internal pure returns (bool) {
        return recoverRoot(ctx, leaf, digest, sig, proof) == root;
    }
}
