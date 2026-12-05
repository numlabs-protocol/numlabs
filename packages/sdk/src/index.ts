/**
 * @numlabs/sdk
 *
 * Post-quantum signatures (ML-DSA, FIPS 204) and key encapsulation (ML-KEM, FIPS 203)
 * behind a deliberately small surface, plus helpers that produce exactly the bytes the
 * Numlabs Solidity verifier expects.
 *
 *   const numlabs = new Numlabs();
 *   const signer = numlabs.createSigner();
 *   const signature = signer.sign("approve 1000 USDC");
 *   numlabs.verify(signer.publicKey, "approve 1000 USDC", signature); // true
 */
import { ml_dsa44, ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem512, ml_kem768, ml_kem1024 } from "@noble/post-quantum/ml-kem.js";
import { keccak_256 } from "@noble/hashes/sha3.js";
import { randomBytes } from "@noble/hashes/utils.js";
import { bytesToHex, hexToBytes, toBytes, concat, uint256, type Bytes, type Hex, type BytesLike } from "./bytes.ts";

export { bytesToHex, hexToBytes, toBytes, type Bytes, type Hex, type BytesLike };

export type SignatureScheme = "ml-dsa-44" | "ml-dsa-65" | "ml-dsa-87";
export type KemScheme = "ml-kem-512" | "ml-kem-768" | "ml-kem-1024";

const DSA = { "ml-dsa-44": ml_dsa44, "ml-dsa-65": ml_dsa65, "ml-dsa-87": ml_dsa87 } as const;
const KEM = { "ml-kem-512": ml_kem512, "ml-kem-768": ml_kem768, "ml-kem-1024": ml_kem1024 } as const;

/** Byte lengths for each ML-DSA parameter set (FIPS 204, Table 2). */
export const SIZES = {
  "ml-dsa-44": { publicKey: 1312, secretKey: 2560, signature: 2420, securityCategory: 2 },
  "ml-dsa-65": { publicKey: 1952, secretKey: 4032, signature: 3309, securityCategory: 3 },
  "ml-dsa-87": { publicKey: 2592, secretKey: 4896, signature: 4627, securityCategory: 5 },
} as const;

export interface NumlabsOptions {
  /** Signature parameter set. ML-DSA-44 is the set the onchain verifier accepts. */
  scheme?: SignatureScheme;
  /** Key encapsulation parameter set used by `createKeyExchange`. */
  kem?: KemScheme;
  /** Optional FIPS 204 context string bound into every signature (max 255 bytes). */
  context?: BytesLike;
}

export interface SignOptions {
  /** Deterministic signing (no fresh randomness). Hedged signing is the default and is preferable. */
  deterministic?: boolean;
}

/** A post-quantum signing identity. Keep `secretKey` (or `seed`) secret. */
export class Signer {
  readonly scheme: SignatureScheme;
  readonly publicKey: Bytes;
  readonly secretKey: Bytes;
  /** The 32-byte seed the key pair was derived from, when known. */
  readonly seed?: Bytes;
  readonly #context: Bytes;

  constructor(scheme: SignatureScheme, keys: { publicKey: Bytes; secretKey: Bytes; seed?: Bytes }, context: Bytes) {
    this.scheme = scheme;
    this.publicKey = keys.publicKey;
    this.secretKey = keys.secretKey;
    this.seed = keys.seed;
    this.#context = context;
  }

  /** Sign a message (string, hex string or bytes). Returns the raw FIPS 204 signature. */
  sign(message: BytesLike, opts: SignOptions = {}): Bytes {
    return DSA[this.scheme].sign(toBytes(message), this.secretKey, {
      context: this.#context,
      extraEntropy: opts.deterministic ? false : undefined,
    });
  }

  /** Hex form of the public key, convenient for storage and for contract calls. */
  get publicKeyHex(): Hex {
    return bytesToHex(this.publicKey);
  }

  /** Stable 32-byte identifier for this key: keccak256(publicKey). Matches `keyId` onchain. */
  get keyId(): Hex {
    return bytesToHex(keccak_256(this.publicKey));
  }
}

/** ML-KEM key exchange: the receiver publishes `publicKey`, a sender encapsulates to it. */
export class KeyExchange {
  readonly scheme: KemScheme;
  readonly publicKey: Bytes;
  readonly secretKey: Bytes;

  constructor(scheme: KemScheme, seed?: Bytes) {
    this.scheme = scheme;
    const keys = KEM[scheme].keygen(seed);
    this.publicKey = keys.publicKey;
    this.secretKey = keys.secretKey;
  }

  /** Sender side: derive a fresh 32-byte shared secret and the ciphertext that conveys it. */
  static encapsulate(scheme: KemScheme, recipientPublicKey: BytesLike): { cipherText: Bytes; sharedSecret: Bytes } {
    return KEM[scheme].encapsulate(toBytes(recipientPublicKey));
  }

  /** Receiver side: recover the shared secret from a ciphertext. */
  decapsulate(cipherText: BytesLike): Bytes {
    return KEM[this.scheme].decapsulate(toBytes(cipherText), this.secretKey);
  }
}

/** Fields that make an onchain authorization unique and non-replayable. */
export interface EvmAuthorization {
  chainId: bigint | number;
  /** The contract that will verify the signature (it binds itself into the digest). */
  verifyingContract: Hex;
  /** Per-key nonce, read from the contract with `nonces(keyId)`. */
  nonce: bigint | number;
  /** ABI-encoded action the contract will execute (or any bytes your contract hashes). */
  data: BytesLike;
}

/** Domain tag shared with `PQAuthorized.sol`. Changing it breaks compatibility. */
export const EVM_DOMAIN_TAG = keccak_256(toBytes("Numlabs.PQAuthorized.v1"));

/**
 * The 32-byte digest `PQAuthorized.sol` reconstructs before calling the verifier:
 * keccak256(abi.encode(DOMAIN_TAG, chainId, verifyingContract, keyId, nonce, keccak256(data)))
 */
export function evmDigest(auth: EvmAuthorization, keyId: Hex): Bytes {
  const address = hexToBytes(auth.verifyingContract);
  if (address.length !== 20) throw new Error("verifyingContract must be a 20-byte address");
  return keccak_256(
    concat(
      EVM_DOMAIN_TAG,
      uint256(BigInt(auth.chainId)),
      concat(new Uint8Array(12), address),
      hexToBytes(keyId),
      uint256(BigInt(auth.nonce)),
      keccak_256(toBytes(auth.data)),
    ),
  );
}

export class Numlabs {
  readonly scheme: SignatureScheme;
  readonly kemScheme: KemScheme;
  readonly #context: Bytes;

  constructor(opts: NumlabsOptions = {}) {
    this.scheme = opts.scheme ?? "ml-dsa-44";
    this.kemScheme = opts.kem ?? "ml-kem-768";
    this.#context = opts.context === undefined ? new Uint8Array(0) : toBytes(opts.context);
    if (this.#context.length > 255) throw new Error("context must be at most 255 bytes");
    if (!(this.scheme in DSA)) throw new Error(`unknown signature scheme ${this.scheme}`);
    if (!(this.kemScheme in KEM)) throw new Error(`unknown KEM scheme ${this.kemScheme}`);
  }

  /** Create a new signer from fresh randomness, or deterministically from a 32-byte seed. */
  createSigner(seed?: BytesLike): Signer {
    const s = seed === undefined ? randomBytes(32) : toBytes(seed);
    if (s.length !== 32) throw new Error("seed must be 32 bytes");
    const keys = DSA[this.scheme].keygen(s);
    return new Signer(this.scheme, { ...keys, seed: s }, this.#context);
  }

  /** Restore a signer from a stored secret key and public key. */
  importSigner(keys: { publicKey: BytesLike; secretKey: BytesLike }): Signer {
    return new Signer(
      this.scheme,
      { publicKey: toBytes(keys.publicKey), secretKey: toBytes(keys.secretKey) },
      this.#context,
    );
  }

  /** Verify a signature. Never throws on malformed input; returns false instead. */
  verify(publicKey: BytesLike, message: BytesLike, signature: BytesLike): boolean {
    try {
      const pk = toBytes(publicKey);
      const sig = toBytes(signature);
      const sizes = SIZES[this.scheme];
      if (pk.length !== sizes.publicKey || sig.length !== sizes.signature) return false;
      return DSA[this.scheme].verify(sig, toBytes(message), pk, { context: this.#context });
    } catch {
      return false;
    }
  }

  /** Generate an ML-KEM key pair for establishing quantum-safe shared secrets. */
  createKeyExchange(seed?: BytesLike): KeyExchange {
    return new KeyExchange(this.kemScheme, seed === undefined ? undefined : toBytes(seed));
  }

  /** Encapsulate a shared secret to someone else's ML-KEM public key. */
  encapsulate(recipientPublicKey: BytesLike) {
    return KeyExchange.encapsulate(this.kemScheme, recipientPublicKey);
  }

  /** Helpers for contracts built on `PQAuthorized.sol`. */
  get evm() {
    const scheme = this.scheme;
    return {
      digest: evmDigest,
      /** Sign an authorization; pass `signature` and `publicKey` straight to your contract. */
      authorize(signer: Signer, auth: EvmAuthorization): { digest: Hex; signature: Hex; publicKey: Hex; keyId: Hex } {
        if (scheme !== "ml-dsa-44" || signer.scheme !== "ml-dsa-44") {
          throw new Error("the onchain verifier accepts ML-DSA-44 signatures");
        }
        const digest = evmDigest(auth, signer.keyId);
        return {
          digest: bytesToHex(digest),
          signature: bytesToHex(signer.sign(digest)),
          publicKey: signer.publicKeyHex,
          keyId: signer.keyId,
        };
      },
    };
  }
}

export default Numlabs;
