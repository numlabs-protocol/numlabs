import { network } from "hardhat";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import { bytesToHex, encodeFunctionData } from "viem";

// Measures verification gas on a pre-Osaka chain (no EIP-7825 cap) so we can see the real cost.
const { viem } = await network.create({ override: { hardfork: "prague", blockGasLimit: 500_000_000n } } as never);
const pc = await viem.getPublicClient();
const [w] = await viem.getWalletClients();
const shake = await viem.deployContract("Shake");
const verifier = await viem.deployContract("MLDSA44Verifier", [shake.address]);
const { publicKey, secretKey } = ml_dsa44.keygen(new Uint8Array(32).fill(7));
const msg = new Uint8Array(32).fill(1);
const sig = ml_dsa44.sign(msg, secretKey);
const data = encodeFunctionData({ abi: verifier.abi, functionName: "verify", args: [bytesToHex(publicKey), bytesToHex(msg), "0x", bytesToHex(sig)] });
const r = await pc.call({ to: verifier.address, data, gas: 400_000_000n });
console.log("result", r.data);
const gas = await pc.estimateGas({ to: verifier.address, data, account: w.account, gas: 400_000_000n });
console.log("verify gas", gas.toLocaleString("en-US"));
// SHAKE cost per call
const shakeData = ("0x01" + (64).toString(16).padStart(8, "0") + bytesToHex(publicKey).slice(2)) as `0x${string}`;
console.log("shake256(pk) gas", (await pc.estimateGas({ to: shake.address, data: shakeData, account: w.account })).toLocaleString("en-US"));
const shake128 = ("0x00" + (840).toString(16).padStart(8, "0") + "ab".repeat(34)) as `0x${string}`;
console.log("shake128(34B -> 840B) gas", (await pc.estimateGas({ to: shake.address, data: shake128, account: w.account })).toLocaleString("en-US"));
