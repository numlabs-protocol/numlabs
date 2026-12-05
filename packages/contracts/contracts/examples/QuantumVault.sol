// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IMLDSAVerifier} from "../interfaces/IMLDSAVerifier.sol";
import {PQAuthorized} from "../PQAuthorized.sol";

/// @title QuantumVault
/// @notice An ETH vault owned by an ML-DSA-44 key rather than an Ethereum address.
///         Deposits are open to anyone; withdrawals and key rotation require a lattice
///         signature from the current owner key. Start here and replace the actions with yours.
contract QuantumVault is PQAuthorized {
    bytes32 public ownerKeyId;

    error TransferFailed();

    event Deposited(address indexed from, uint256 amount);
    event Withdrawn(address indexed to, uint256 amount);
    event OwnerKeyRotated(bytes32 indexed previousKeyId, bytes32 indexed newKeyId);

    constructor(IMLDSAVerifier verifier_, bytes32 ownerKeyId_) PQAuthorized(verifier_) {
        ownerKeyId = ownerKeyId_;
    }

    receive() external payable {
        emit Deposited(msg.sender, msg.value);
    }

    /// @notice Send `amount` wei to `to`. Anyone may submit; only the owner key can authorize.
    function withdraw(address payable to, uint256 amount, bytes calldata publicKey, bytes calldata signature)
        external
    {
        _consumeAuthorization(ownerKeyId, publicKey, abi.encode(this.withdraw.selector, to, amount), signature);
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit Withdrawn(to, amount);
    }

    /// @notice Hand ownership to a new ML-DSA key (for example after a scheduled rotation).
    function rotateOwnerKey(bytes32 newKeyId, bytes calldata publicKey, bytes calldata signature) external {
        _consumeAuthorization(ownerKeyId, publicKey, abi.encode(this.rotateOwnerKey.selector, newKeyId), signature);
        emit OwnerKeyRotated(ownerKeyId, newKeyId);
        ownerKeyId = newKeyId;
    }
}
