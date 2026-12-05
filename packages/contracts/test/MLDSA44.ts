import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { network } from "hardhat";
import { shake128, shake256 } from "@noble/hashes/sha3.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { bytesToHex, concatHex, encodeAbiParameters, encodeFunctionData, toFunctionSelector, type Hex } from "viem";
import { Numlabs } from "@numlabs/sdk";

const hex = (b: Uint8Array) => bytesToHex(b);
const rnd = (n: number) => crypto.getRandomValues(new Uint8Array(n));

describe("ML-DSA-44 on the EVM", async function () {
  const { viem } = await network.create();
  const publicClient = await viem.getPublicClient();
  const [wallet, stranger] = await viem.getWalletClients();

  const shake = await viem.deployContract("Shake");
  const verifier = await viem.deployContract("MLDSA44Verifier", [shake.address]);

  async function shakeOnChain(variant: 0 | 1, msg: Uint8Array, outLen: number): Promise<Hex> {
    const data = concatHex([
      variant === 0 ? "0x00" : "0x01",
      `0x${outLen.toString(16).padStart(8, "0")}`,
      hex(msg),
    ]);
    const { data: out } = await publicClient.call({ to: shake.address, data });
    return out ?? "0x";
  }

  it("SHAKE128 and SHAKE256 match FIPS 202 at every block boundary", async function () {
    const lengths = [0, 1, 31, 32, 33, 135, 136, 137, 167, 168, 169, 272, 300, 1312];
    for (const len of lengths) {
      const msg = rnd(len);
      for (const outLen of [32, 64, 136, 168, 840]) {
        assert.equal(await shakeOnChain(0, msg, outLen), hex(shake128(msg, { dkLen: outLen })), `shake128 len=${len} out=${outLen}`);
        assert.equal(await shakeOnChain(1, msg, outLen), hex(shake256(msg, { dkLen: outLen })), `shake256 len=${len} out=${outLen}`);
      }
    }
  });

  it("accepts valid signatures from an independent implementation", async function () {
    for (let i = 0; i < 6; i++) {
      const { publicKey, secretKey } = ml_dsa44.keygen(rnd(32));
      const msg = rnd(i * 37);
      const context = i % 2 === 0 ? new Uint8Array(0) : rnd(i * 20);
      const sig = ml_dsa44.sign(msg, secretKey, { context });
      assert.equal(ml_dsa44.verify(sig, msg, publicKey, { context }), true);
      const ok = await verifier.read.verify([hex(publicKey), hex(msg), hex(context), hex(sig)]);
      assert.equal(ok, true, `signature ${i} should verify`);
    }
  });

  it("rejects forgeries, wrong keys, wrong messages and malformed input", async function () {
    const { publicKey, secretKey } = ml_dsa44.keygen(rnd(32));
    const other = ml_dsa44.keygen(rnd(32));
    const msg = rnd(32);
    const sig = ml_dsa44.sign(msg, secretKey);
    const v = (pk: Uint8Array, m: Uint8Array, ctx: Uint8Array, s: Uint8Array) =>
      verifier.read.verify([hex(pk), hex(m), hex(ctx), hex(s)]);

    assert.equal(await v(publicKey, msg, new Uint8Array(0), sig), true);
    assert.equal(await v(other.publicKey, msg, new Uint8Array(0), sig), false, "wrong key");
    assert.equal(await v(publicKey, rnd(32), new Uint8Array(0), sig), false, "wrong message");
    assert.equal(await v(publicKey, msg, new Uint8Array([1]), sig), false, "wrong context");

    for (const at of [0, 31, 32, 500, 2335, 2340, 2419]) {
      const bad = sig.slice();
      bad[at] ^= 0x01;
      assert.equal(await v(publicKey, msg, new Uint8Array(0), bad), false, `bit flip at ${at}`);
    }
    for (const at of [0, 40, 1311]) {
      const bad = publicKey.slice();
      bad[at] ^= 0x80;
      assert.equal(await v(bad, msg, new Uint8Array(0), sig), false, `public key flip at ${at}`);
    }
    assert.equal(await v(publicKey, msg, new Uint8Array(0), sig.slice(0, 2419)), false, "short signature");
    assert.equal(await v(publicKey.slice(0, 100), msg, new Uint8Array(0), sig), false, "short key");
  });

  it("reports verification gas", async function () {
    const { publicKey, secretKey } = ml_dsa44.keygen(rnd(32));
    const msg = rnd(32);
    const sig = ml_dsa44.sign(msg, secretKey);
    const data = encodeFunctionData({
      abi: verifier.abi,
      functionName: "verify",
      args: [hex(publicKey), hex(msg), "0x", hex(sig)],
    });
    const gas = await publicClient.estimateGas({ to: verifier.address, data, account: wallet.account });
    console.log(`      MLDSA44Verifier.verify: ${gas.toLocaleString("en-US")} gas`);
    assert.ok(gas < 16_777_216n, "must fit under the EIP-7825 per-transaction gas cap");
  });

  it("QuantumVault: a lattice signature moves funds, replays and impostors do not", async function () {
    const numlabs = new Numlabs();
    const owner = numlabs.createSigner();
    const impostor = numlabs.createSigner();
    const vault = await viem.deployContract("QuantumVault", [verifier.address, owner.keyId]);
    const chainId = BigInt(await publicClient.getChainId());

    await wallet.sendTransaction({ to: vault.address, value: 10n ** 18n });
    const recipient = "0x000000000000000000000000000000000000dEaD" as const;
    const amount = 4n * 10n ** 17n;
    // Same bytes the contract hashes: abi.encode(this.withdraw.selector, to, amount)
    const action = encodeAbiParameters(
      [{ type: "bytes4" }, { type: "address" }, { type: "uint256" }],
      [toFunctionSelector("withdraw(address,uint256,bytes,bytes)"), recipient, amount],
    );

    const nonce = await vault.read.nonces([owner.keyId]);
    const auth = numlabs.evm.authorize(owner, { chainId, verifyingContract: vault.address, nonce, data: action });
    const onChainDigest = await vault.read.authorizationDigest([owner.keyId, action]);
    assert.equal(auth.digest, onChainDigest, "SDK and contract agree on the digest");

    const before = await publicClient.getBalance({ address: recipient });
    // Submitted by a stranger: authority comes from the ML-DSA signature, not msg.sender.
    const hash = await vault.write.withdraw([recipient, amount, auth.publicKey, auth.signature], {
      account: stranger.account,
    });
    const receipt = await publicClient.waitForTransactionReceipt({ hash });
    console.log(`      QuantumVault.withdraw: ${receipt.gasUsed.toLocaleString("en-US")} gas`);
    const after = await publicClient.getBalance({ address: recipient });
    assert.equal(after - before, amount);

    await assert.rejects(
      vault.write.withdraw([recipient, amount, auth.publicKey, auth.signature]),
      /InvalidSignature/,
      "replay must fail",
    );

    const forged = numlabs.evm.authorize(impostor, { chainId, verifyingContract: vault.address, nonce: 0n, data: action });
    await assert.rejects(
      vault.write.withdraw([recipient, amount, forged.publicKey, forged.signature]),
      /InvalidPublicKey/,
      "a different key must fail",
    );
  });
});
