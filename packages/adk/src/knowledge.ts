/**
 * Grounding notes an agent can cite instead of guessing. Kept short, factual and dated.
 */
export const KNOWLEDGE = {
  "ml-dsa": `ML-DSA (FIPS 204, published by NIST on 13 August 2024) is the module-lattice signature scheme derived from CRYSTALS-Dilithium.
Parameter sets and sizes in bytes (public key / signature): ML-DSA-44: 1312 / 2420 (category 2). ML-DSA-65: 1952 / 3309 (category 3). ML-DSA-87: 2592 / 4627 (category 5).
Signing is hedged (randomized) by default. A context string of up to 255 bytes provides domain separation.
Numlabs SDK: new Numlabs({ scheme }).createSigner(); signer.sign(msg); numlabs.verify(pk, msg, sig).`,

  "ml-kem": `ML-KEM (FIPS 203, published 13 August 2024) is the key-encapsulation mechanism derived from CRYSTALS-Kyber.
ML-KEM-768 is the general-purpose default: 1184-byte public key, 1088-byte ciphertext, 32-byte shared secret.
Use it for anything encrypted today that must stay confidential for years (harvest-now, decrypt-later).
Numlabs SDK: const bob = numlabs.createKeyExchange(); const { cipherText, sharedSecret } = numlabs.encapsulate(bob.publicKey); bob.decapsulate(cipherText).`,

  evm: `On the EVM, Numlabs ships MLDSA44Verifier (stateless, deploy once per chain, needs a Shake contract) and PQAuthorized (an abstract base).
Full FIPS 204 verification costs roughly 13M gas, inside the 16,777,216 per-transaction cap introduced by EIP-7825. It is practical on L2s and for high-value L1 actions.
PQAuthorized signs keccak256(abi.encode(DOMAIN_TAG, chainid, contract, keyId, nonce, keccak256(data))) where keyId = keccak256(publicKey). Nonces are per key; anyone may relay.
Client: numlabs.evm.authorize(signer, { chainId, verifyingContract, nonce, data }) returns { signature, publicKey, keyId, digest }.`,

  threat: `Shor's algorithm on a large fault-tolerant quantum computer breaks RSA, finite-field Diffie-Hellman and every elliptic-curve scheme (ECDSA, EdDSA, ECDH).
Two distinct risks: (1) harvest-now, decrypt-later against encrypted data, mitigated with ML-KEM today; (2) forgery against signatures, which becomes possible the day a capable machine exists, and against any public key already exposed onchain.
On Ethereum, an externally owned account's public key is revealed by its first signed transaction, so long-lived EOAs and multisigs are exposed retroactively.
Policy anchors: NIST IR 8547 (initial public draft, November 2024) proposes deprecating quantum-vulnerable public-key algorithms after 2030 and disallowing them after 2035. NSA CNSA 2.0 sets 2030 to 2033 targets for national security systems.`,

  migration: `Migration order that works in practice:
1. Inventory: run numlabs_scan to list every ecrecover, ECDSA, Ed25519, RSA and DH dependency.
2. Protect data in transit with ML-KEM (hybrid with X25519 if peers require it).
3. Move high-value authorization (treasuries, upgrades, admin roles, bridges) to ML-DSA via PQAuthorized.
4. Keep the classical signature as a second factor during transition so neither scheme alone is a single point of failure.
5. Rotate keys with a signed rotateOwnerKey action rather than redeploying.`,
} as const;

export type KnowledgeTopic = keyof typeof KNOWLEDGE;
