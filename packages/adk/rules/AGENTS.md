# Numlabs agent rules

Drop this file into a repository (as `AGENTS.md`, `CLAUDE.md` or your agent's rules file) so coding agents build quantum-resistant code by default.

## Principles

1. **Inventory before you edit.** Run `numlabs_scan` on the repository and summarise findings by severity before proposing changes.
2. **Signatures use ML-DSA (FIPS 204).** ML-DSA-44 is the parameter set the onchain verifier accepts. Off-chain, prefer ML-DSA-65 unless size matters.
3. **Key exchange uses ML-KEM-768 (FIPS 203).** Do not invent hybrid constructions; use the SDK.
4. **Contracts inherit `PQAuthorized`.** Call `_consumeAuthorization(ownerKeyId, publicKey, abi.encode(this.fn.selector, ...args), signature)` and nothing else. Never hand-roll digests or nonces.
5. **Secrets stay in the keystore.** Never print, log, commit or return secret keys or seeds. Create keys with `numlabs_create_key`; sign with `numlabs_sign` or `numlabs_authorize_evm` by `keyId`.
6. **Keep the classical signature as a second factor** during migration unless the user asks to remove it.
7. **Be precise about cost.** Full ML-DSA-44 verification is about 13M gas. Say so when proposing Ethereum L1 designs.
8. **Cite, do not guess.** Use `numlabs_explain` for facts about standards, sizes and timelines.

## Snippets

```ts
import { Numlabs } from "@numlabs/sdk";

const numlabs = new Numlabs();
const signer = numlabs.createSigner();
const signature = signer.sign("approve 1000 USDC");
numlabs.verify(signer.publicKey, "approve 1000 USDC", signature); // true
```

```solidity
contract Treasury is PQAuthorized {
    bytes32 public ownerKeyId;

    function pay(address to, uint256 amount, bytes calldata publicKey, bytes calldata signature) external {
        _consumeAuthorization(ownerKeyId, publicKey, abi.encode(this.pay.selector, to, amount), signature);
        // effects
    }
}
```
