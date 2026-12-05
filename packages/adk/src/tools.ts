import { z } from "zod/v4";
import { Numlabs, bytesToHex, type Hex } from "@numlabs/sdk";
import { scan } from "./scan.ts";
import { scaffoldContract } from "./scaffold.ts";
import { KNOWLEDGE, type KnowledgeTopic } from "./knowledge.ts";
import { Keystore } from "./keystore.ts";

const scheme = z.enum(["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]).default("ml-dsa-44");
const hex = z.string().regex(/^0x[0-9a-fA-F]*$/, "0x-prefixed hex");

/** A framework-agnostic tool: name, description, zod input schema and handler. */
export interface Tool<S extends z.ZodRawShape = z.ZodRawShape> {
  name: string;
  description: string;
  input: S;
  run: (args: z.infer<z.ZodObject<S>>) => Promise<unknown>;
}

const tool = <S extends z.ZodRawShape>(t: Tool<S>) => t as unknown as Tool;

export function createTools(keystore = new Keystore()): Tool[] {
  return [
    tool({
      name: "numlabs_scan",
      description:
        "Scan a file or directory for quantum-vulnerable cryptography (ecrecover, ECDSA, secp256k1, Ed25519, RSA, Diffie-Hellman) and return each finding with a migration recommendation. Run this first when asked to make a codebase quantum resistant.",
      input: { path: z.string().describe("File or directory to scan") },
      run: async ({ path }) => {
        const findings = await scan(path);
        const bySeverity = { high: 0, medium: 0 };
        findings.forEach((f) => bySeverity[f.severity]++);
        return { total: findings.length, bySeverity, findings: findings.slice(0, 200) };
      },
    }),
    tool({
      name: "numlabs_create_key",
      description:
        "Create an ML-DSA signing key in the local Numlabs keystore. Returns only the keyId and public key; the secret never leaves the keystore.",
      input: { scheme, label: z.string().optional() },
      run: async ({ scheme, label }) => keystore.create(scheme, label),
    }),
    tool({
      name: "numlabs_list_keys",
      description: "List keys in the local Numlabs keystore.",
      input: {},
      run: async () => keystore.list(),
    }),
    tool({
      name: "numlabs_sign",
      description: "Sign a message (UTF-8 text, or 0x-prefixed hex) with a keystore key. Returns the ML-DSA signature as hex.",
      input: { keyId: hex, message: z.string() },
      run: async ({ keyId, message }) => {
        const { signer } = await keystore.signer(keyId);
        return { signature: bytesToHex(signer.sign(message)), publicKey: signer.publicKeyHex };
      },
    }),
    tool({
      name: "numlabs_verify",
      description: "Verify an ML-DSA signature over a message (UTF-8 text, or 0x-prefixed hex).",
      input: { publicKey: hex, message: z.string(), signature: hex, scheme },
      run: async ({ publicKey, message, signature, scheme }) => ({
        valid: new Numlabs({ scheme }).verify(publicKey, message, signature),
      }),
    }),
    tool({
      name: "numlabs_authorize_evm",
      description:
        "Produce an ML-DSA-44 authorization for a contract built on PQAuthorized: signs keccak256(abi.encode(DOMAIN_TAG, chainId, contract, keyId, nonce, keccak256(data))). Read the nonce from nonces(keyId) first.",
      input: {
        keyId: hex,
        chainId: z.number().int().nonnegative(),
        verifyingContract: hex.length(42),
        nonce: z.number().int().nonnegative(),
        data: hex.describe("abi.encode(selector, ...args) exactly as the contract hashes it"),
      },
      run: async ({ keyId, chainId, verifyingContract, nonce, data }) => {
        const { numlabs, signer } = await keystore.signer(keyId);
        return numlabs.evm.authorize(signer, { chainId, verifyingContract: verifyingContract as Hex, nonce, data });
      },
    }),
    tool({
      name: "numlabs_scaffold_contract",
      description:
        "Generate a Solidity contract that inherits PQAuthorized, with one ML-DSA-authorized external function per action. Returns the source code.",
      input: {
        contractName: z.string(),
        actions: z.array(
          z.object({
            name: z.string(),
            params: z.array(z.object({ type: z.string(), name: z.string() })).default([]),
          }),
        ),
      },
      run: async ({ contractName, actions }) => ({ source: scaffoldContract(contractName, actions) }),
    }),
    tool({
      name: "numlabs_explain",
      description:
        "Return vetted reference notes on a topic so answers stay accurate: ml-dsa, ml-kem, evm, threat, migration.",
      input: { topic: z.enum(Object.keys(KNOWLEDGE) as [KnowledgeTopic, ...KnowledgeTopic[]]) },
      run: async ({ topic }) => ({ topic, notes: KNOWLEDGE[topic] }),
    }),
  ];
}

/** Tool definitions in the shape the Claude Messages API expects. */
export function toAnthropicTools(tools = createTools()) {
  return tools.map((t) => ({
    name: t.name,
    description: t.description,
    input_schema: z.toJSONSchema(z.object(t.input)),
  }));
}

/** Tool definitions in the common `{ type: "function", function: {...} }` shape. */
export function toFunctionTools(tools = createTools()) {
  return tools.map((t) => ({
    type: "function" as const,
    function: { name: t.name, description: t.description, parameters: z.toJSONSchema(z.object(t.input)) },
  }));
}

/** Execute a tool call by name with already-parsed arguments. */
export async function runTool(name: string, args: unknown, tools = createTools()) {
  const t = tools.find((x) => x.name === name);
  if (!t) throw new Error(`unknown tool ${name}`);
  return t.run(z.object(t.input).parse(args));
}
