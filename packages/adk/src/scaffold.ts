/** Generates a Solidity contract whose functions are authorized by ML-DSA-44 signatures. */
export interface ScaffoldAction {
  /** Function name, e.g. "withdraw". */
  name: string;
  /** Solidity parameters, e.g. [{ type: "address", name: "to" }, { type: "uint256", name: "amount" }]. */
  params: { type: string; name: string }[];
}

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;
const TYPE = /^(address|bool|string|bytes([1-9]|[12][0-9]|3[0-2])?|u?int(8|16|24|32|40|48|56|64|72|80|88|96|104|112|120|128|136|144|152|160|168|176|184|192|200|208|216|224|232|240|248|256)?)(\[\])?$/;

function check(name: string, what: string) {
  if (!IDENT.test(name)) throw new Error(`invalid ${what}: ${name}`);
}

const needsLocation = (t: string) => t === "string" || t === "bytes" || t.endsWith("[]");

export function scaffoldContract(contractName: string, actions: ScaffoldAction[]): string {
  check(contractName, "contract name");
  if (actions.length === 0) throw new Error("at least one action is required");

  const fns = actions
    .map((a) => {
      check(a.name, "function name");
      a.params.forEach((p) => {
        check(p.name, "parameter name");
        if (!TYPE.test(p.type)) throw new Error(`unsupported type: ${p.type}`);
      });
      const sigTypes = [...a.params.map((p) => p.type), "bytes", "bytes"].join(",");
      const params = a.params.map((p) => `${p.type}${needsLocation(p.type) ? " calldata" : ""} ${p.name}`);
      const args = a.params.map((p) => p.name);
      const head = [...params, "bytes calldata publicKey", "bytes calldata signature"].join(", ");
      return `    /// @notice ${a.name}(${sigTypes}), authorized by the owner's ML-DSA-44 key.
    function ${a.name}(${head}) external {
        _consumeAuthorization(
            ownerKeyId,
            publicKey,
            abi.encode(this.${a.name}.selector${args.length ? ", " + args.join(", ") : ""}),
            signature
        );
        // TODO: implement ${a.name}
    }`;
    })
    .join("\n\n");

  return `// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.24;

import {IMLDSAVerifier} from "./interfaces/IMLDSAVerifier.sol";
import {PQAuthorized} from "./PQAuthorized.sol";

/// @title ${contractName}
/// @notice Every state-changing action below requires an ML-DSA-44 (FIPS 204) signature
///         from the owner key. Sign on the client with numlabs.evm.authorize(signer, {
///         chainId, verifyingContract, nonce: nonces(ownerKeyId), data: abi.encode(selector, ...args) }).
contract ${contractName} is PQAuthorized {
    bytes32 public ownerKeyId;

    constructor(IMLDSAVerifier verifier_, bytes32 ownerKeyId_) PQAuthorized(verifier_) {
        ownerKeyId = ownerKeyId_;
    }

${fns}
}
`;
}
