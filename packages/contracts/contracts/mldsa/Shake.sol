// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {Keccak} from "./Keccak.sol";

/// @title Shake
/// @notice Stateless SHAKE128 / SHAKE256 service used by MLDSA44Verifier.
/// @dev    Compiled on its own with the legacy pipeline (see hardhat.config.ts): the unrolled
///         permutation stays compact and cheap there, while the verifier uses via-IR.
///         Raw calldata: [1 byte variant: 0 = SHAKE128, 1 = SHAKE256][4 bytes outLen][message].
///         Returns exactly outLen raw bytes.
contract Shake {
    fallback(bytes calldata data) external returns (bytes memory) {
        require(data.length >= 5);
        uint256 rate = data[0] == 0 ? Keccak.SHAKE128_RATE : Keccak.SHAKE256_RATE;
        uint256 outLen = uint32(bytes4(data[1:5]));
        return Keccak.sponge(data[5:], rate, outLen);
    }
}
