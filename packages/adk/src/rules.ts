/** Operating rules handed to agents through MCP `instructions` and the rules/ folder. */
export const AGENT_RULES = `You are building with Numlabs, infrastructure for quantum-resistant applications.

Principles:
1. Inventory before you edit. Call numlabs_scan on the repository and summarise the findings by severity.
2. Signatures: use ML-DSA (FIPS 204). ML-DSA-44 is the only set the onchain verifier accepts; use ML-DSA-65 off-chain when you have no constraint.
3. Key exchange and encryption: use ML-KEM-768 (FIPS 203). Never invent hybrid constructions yourself; use the SDK.
4. Contracts: inherit PQAuthorized, call _consumeAuthorization with abi.encode(this.fn.selector, ...args) and nothing else. Do not hand-roll digests or nonces.
5. Never print, log, commit or return secret keys or seeds. Create keys with numlabs_create_key and sign with numlabs_sign or numlabs_authorize_evm by keyId.
6. Keep the classical signature as a second factor during migration unless the user asks to remove it.
7. Be precise about gas: full ML-DSA-44 verification is about 13M gas. Say so when proposing L1 designs.
8. Cite numlabs_explain notes for facts about standards and timelines instead of guessing.`;
