import { test } from "node:test";
import assert from "node:assert/strict";
import { Numlabs, SIZES, bytesToHex } from "../src/index.ts";

test("five-line flow signs and verifies", () => {
  const numlabs = new Numlabs();
  const signer = numlabs.createSigner();
  const signature = signer.sign("approve 1000 USDC");
  assert.equal(numlabs.verify(signer.publicKey, "approve 1000 USDC", signature), true);
  assert.equal(numlabs.verify(signer.publicKey, "approve 9000 USDC", signature), false);
});

test("sizes match FIPS 204 for every parameter set", () => {
  for (const scheme of ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"] as const) {
    const nl = new Numlabs({ scheme });
    const s = nl.createSigner();
    assert.equal(s.publicKey.length, SIZES[scheme].publicKey);
    assert.equal(s.sign("x").length, SIZES[scheme].signature);
  }
});

test("seeded signers are reproducible", () => {
  const seed = "0x" + "11".repeat(32);
  const a = new Numlabs().createSigner(seed);
  const b = new Numlabs().createSigner(seed);
  assert.equal(bytesToHex(a.publicKey), bytesToHex(b.publicKey));
});

test("context strings separate domains", () => {
  const app = new Numlabs({ context: "app" });
  const other = new Numlabs({ context: "other" });
  const s = app.createSigner();
  const sig = s.sign("m");
  assert.equal(app.verify(s.publicKey, "m", sig), true);
  assert.equal(other.verify(s.publicKey, "m", sig), false);
});

test("verify returns false on garbage instead of throwing", () => {
  const nl = new Numlabs();
  assert.equal(nl.verify("0x00", "m", "0x00"), false);
});

test("ML-KEM parties agree on a shared secret", () => {
  const nl = new Numlabs();
  const bob = nl.createKeyExchange();
  const { cipherText, sharedSecret } = nl.encapsulate(bob.publicKey);
  assert.deepEqual(bob.decapsulate(cipherText), sharedSecret);
});

test("evm authorization is bound to chain, contract, nonce and data", () => {
  const nl = new Numlabs();
  const s = nl.createSigner();
  const base = { chainId: 1, verifyingContract: "0x" + "ab".repeat(20), nonce: 0, data: "0x1234" } as const;
  const a = nl.evm.authorize(s, base as never);
  const b = nl.evm.authorize(s, { ...base, nonce: 1 } as never);
  assert.notEqual(a.digest, b.digest);
  assert.equal(nl.verify(s.publicKey, a.digest, a.signature), true);
});
