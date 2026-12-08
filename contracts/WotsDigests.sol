// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @title WotsDigests
/// @notice The digests a WOTS vault key set signs, byte for byte as in SPEC.md and the TypeScript library.
library WotsDigests {
    bytes32 internal constant SPEND_TAG = keccak256("WotsVault.Spend(v1)");
    bytes32 internal constant KEYGEN_TAG = keccak256("WotsVault.Keygen(v1)");
    bytes32 internal constant ATTEST_TAG = keccak256("WotsVault.Attestation(v1)");
    bytes32 internal constant CONTEXT_TAG = keccak256("WotsVault.Context(v1)");

    /// @notice Public context of one key set: separates every chain, vault and key epoch.
    function keyContext(uint256 chainId, address vault, uint256 epoch) internal pure returns (bytes32) {
        return keccak256(abi.encode(CONTEXT_TAG, chainId, vault, epoch));
    }

    /// @notice What a spend signs: the vault acts on exactly these fields (`dataHash` = keccak256 of the call data);
    ///         `deadline` is the last block timestamp at which the vault accepts the spend.
    function spendDigest(
        uint256 chainId,
        address vault,
        uint256 epoch,
        uint256 leaf,
        address target,
        uint256 value,
        bytes32 dataHash,
        uint256 minGas,
        uint256 deadline
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(SPEND_TAG, chainId, vault, epoch, leaf, target, value, dataHash, minGas, deadline));
    }

    /// @notice What leaf 0 of a key set signs: the root, the wallet the keys belong to, the key mode and, for a
    ///         launch, the metadata attestation (zero otherwise).
    function keygenDigest(
        uint256 chainId,
        address vault,
        uint256 epoch,
        bytes32 root,
        address keyOwner,
        uint8 keyMode,
        bytes32 attestation
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(KEYGEN_TAG, chainId, vault, epoch, root, keyOwner, uint256(keyMode), attestation));
    }

    /// @notice The token metadata a launch's keys vouch for.
    function attestationDigest(
        uint256 chainId,
        address launcher,
        address vault,
        bytes32 launchId,
        bytes32 nameHash,
        bytes32 symbolHash,
        bytes32 imageHash
    ) internal pure returns (bytes32) {
        return keccak256(abi.encode(ATTEST_TAG, chainId, launcher, vault, launchId, nameHash, symbolHash, imageHash));
    }
}
