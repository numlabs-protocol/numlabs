import hardhatToolboxViemPlugin from "@nomicfoundation/hardhat-toolbox-viem";
import { configVariable, defineConfig } from "hardhat/config";

export default defineConfig({
  plugins: [hardhatToolboxViemPlugin],
  solidity: {
    profiles: {
      default: {
        compilers: [
          {
            version: "0.8.30",
            settings: { viaIR: true, optimizer: { enabled: true, runs: 200 } },
          },
        ],
        overrides: {
          // The unrolled Keccak permutation is far smaller and cheaper through the
          // legacy pipeline; via-IR moves its many live lanes to memory.
          "contracts/mldsa/Shake.sol": {
            version: "0.8.30",
            settings: { optimizer: { enabled: true, runs: 200 } },
          },
        },
      },
    },
  },
  networks: {
    hardhatMainnet: {
      type: "edr-simulated",
      chainType: "l1",
    },
    sepolia: {
      type: "http",
      chainType: "l1",
      url: configVariable("SEPOLIA_RPC_URL"),
      accounts: [configVariable("SEPOLIA_PRIVATE_KEY")],
    },
  },
});
