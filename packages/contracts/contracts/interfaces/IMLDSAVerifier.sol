// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

/// @notice A stateless verifier for ML-DSA (FIPS 204) signatures.
interface IMLDSAVerifier {
    /// @param publicKey Encoded ML-DSA public key.
    /// @param message   Message that was signed (contracts usually pass a 32-byte digest).
    /// @param context   FIPS 204 context string (at most 255 bytes, usually empty).
    /// @param signature Encoded ML-DSA signature.
    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool);
}
