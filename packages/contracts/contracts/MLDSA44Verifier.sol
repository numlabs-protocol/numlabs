// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IMLDSAVerifier} from "./interfaces/IMLDSAVerifier.sol";
import {MLDSA44} from "./mldsa/MLDSA44.sol";

/// @title MLDSA44Verifier
/// @notice Deploy once per chain and share it: every contract that accepts ML-DSA-44
///         signatures can point at the same stateless instance.
contract MLDSA44Verifier is IMLDSAVerifier {
    /// @notice The SHAKE128 / SHAKE256 service this verifier hashes with.
    address public immutable shake;

    constructor(address shake_) {
        shake = shake_;
    }

    function verify(bytes calldata publicKey, bytes calldata message, bytes calldata context, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return MLDSA44.verify(shake, publicKey, message, context, signature);
    }
}
