import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { createTools, runTool, toAnthropicTools, scaffoldContract, Keystore } from "../src/index.ts";

test("scan finds classical signature dependencies", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "nl-scan-"));
  await writeFile(path.join(dir, "Wallet.sol"), "contract W { function f(bytes32 h, uint8 v, bytes32 r, bytes32 s) external { address a = ecrecover(h, v, r, s); } }");
  await writeFile(path.join(dir, "client.ts"), "const sig = await wallet.signMessage(msg);\nconst k = 'ed25519';");
  const out = (await runTool("numlabs_scan", { path: dir })) as { total: number; findings: { scheme: string }[] };
  assert.equal(out.total, 3);
  assert.ok(out.findings.some((f) => f.scheme === "ECDSA secp256k1"));
  assert.ok(out.findings.some((f) => f.scheme === "EdDSA"));
});

test("keystore signs by keyId without exposing secrets", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "nl-ks-"));
  const tools = createTools(new Keystore(dir));
  const key = (await runTool("numlabs_create_key", {}, tools)) as Record<string, string>;
  assert.ok(key.keyId && key.publicKey);
  assert.equal("secretKey" in key || "seed" in key, false);
  const { signature } = (await runTool("numlabs_sign", { keyId: key.keyId, message: "hello" }, tools)) as { signature: string };
  const { valid } = (await runTool("numlabs_verify", { publicKey: key.publicKey, message: "hello", signature }, tools)) as { valid: boolean };
  assert.equal(valid, true);
});

test("scaffold emits a PQAuthorized contract", () => {
  const src = scaffoldContract("Treasury", [{ name: "pay", params: [{ type: "address", name: "to" }, { type: "uint256", name: "amount" }] }]);
  assert.match(src, /contract Treasury is PQAuthorized/);
  assert.match(src, /abi\.encode\(this\.pay\.selector, to, amount\)/);
  assert.throws(() => scaffoldContract("Bad Name", [{ name: "x", params: [] }]));
});

test("tool schemas export for model APIs", () => {
  const tools = toAnthropicTools();
  assert.ok(tools.length >= 8);
  assert.equal((tools[0].input_schema as { type: string }).type, "object");
});
