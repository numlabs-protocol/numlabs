# Numlabs

Build quantum-secure DeFi applications. Numlabs replaces the elliptic-curve signatures that a large quantum computer would break with ML-DSA (FIPS 204), in your app and inside your smart contracts.

```ts
import { Numlabs } from "@numlabs/sdk";

const numlabs = new Numlabs();
const signer = numlabs.createSigner();
const signature = signer.sign("approve 1000 USDC");
numlabs.verify(signer.publicKey, "approve 1000 USDC", signature); // true
```

## Packages

| Package | What it is |
| :- | :- |
| [`@numlabs/sdk`](packages/sdk) | ML-DSA signing and verification, ML-KEM key exchange, and helpers that produce exactly the bytes the contracts verify. |
| [`@numlabs/contracts`](packages/contracts) | A NIST-conformant ML-DSA-44 verifier in Solidity, the `PQAuthorized` base contract and the `QuantumVault` example. |
| [`@numlabs/adk`](packages/adk) | Agent Development Kit: an MCP server, tools and an `AGENTS.md` so AI agents write post-quantum code by default. |

## Develop

```bash
npm install
npm run build
npm test
```

Full ML-DSA-44 verification onchain costs about 13 million gas. See the [gas notes](https://github.com/numlabs-protocol/numlabs-docs/blob/main/contracts/gas.md).

## Documentation

[numlabs-protocol/numlabs-docs](https://github.com/numlabs-protocol/numlabs-docs)

## License

Apache 2.0. See [LICENSE](LICENSE).
