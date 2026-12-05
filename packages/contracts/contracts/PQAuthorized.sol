// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IMLDSAVerifier} from "./interfaces/IMLDSAVerifier.sol";

/// @title PQAuthorized
/// @notice Inherit this to gate any function behind an ML-DSA-44 signature instead of
///         msg.sender. Keys are identified by keyId = keccak256(publicKey); the contract
///         stores only that hash, and callers pass the public key alongside the signature.
///
///         The signed message is a 32-byte digest that binds the chain, this contract,
///         the key, a per-key nonce and the exact action data, so a signature can be
///         executed once, here, for that action and nothing else:
///
///         keccak256(abi.encode(DOMAIN_TAG, block.chainid, address(this), keyId, nonce, keccak256(data)))
///
///         Because authority comes from the lattice signature, anyone (a relayer, a bundler,
///         a stranger) can submit the transaction. A future break of secp256k1 does not let an
///         attacker move anything guarded by `_consumeAuthorization`.
abstract contract PQAuthorized {
    bytes32 public constant DOMAIN_TAG = keccak256("Numlabs.PQAuthorized.v1");

    IMLDSAVerifier public immutable verifier;

    /// @notice Next unused nonce per key.
    mapping(bytes32 keyId => uint256) public nonces;

    error InvalidPublicKey();
    error InvalidSignature();

    event Authorized(bytes32 indexed keyId, uint256 nonce, bytes32 dataHash);

    constructor(IMLDSAVerifier verifier_) {
        verifier = verifier_;
    }

    function keyIdOf(bytes calldata publicKey) public pure returns (bytes32) {
        return keccak256(publicKey);
    }

    /// @notice The digest a key must sign to authorize `data` at its current nonce.
    function authorizationDigest(bytes32 keyId, bytes memory data) public view returns (bytes32) {
        return _digest(keyId, nonces[keyId], keccak256(data));
    }

    /// @dev Verifies the signature over `data` for `expectedKeyId`, then burns the nonce.
    ///      Reverts on any failure; returns normally only for a fresh, valid authorization.
    function _consumeAuthorization(
        bytes32 expectedKeyId,
        bytes calldata publicKey,
        bytes memory data,
        bytes calldata signature
    ) internal {
        bytes32 keyId = keccak256(publicKey);
        if (keyId != expectedKeyId) revert InvalidPublicKey();
        uint256 nonce = nonces[keyId];
        bytes32 dataHash = keccak256(data);
        bytes32 digest = _digest(keyId, nonce, dataHash);
        if (!verifier.verify(publicKey, abi.encodePacked(digest), "", signature)) revert InvalidSignature();
        nonces[keyId] = nonce + 1;
        emit Authorized(keyId, nonce, dataHash);
    }

    function _digest(bytes32 keyId, uint256 nonce, bytes32 dataHash) private view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN_TAG, block.chainid, address(this), keyId, nonce, dataHash));
    }
}
