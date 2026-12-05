import { readdir, readFile, stat } from "node:fs/promises";
import path from "node:path";

/** A place where code relies on a signature or key-exchange scheme that Shor's algorithm breaks. */
export interface Finding {
  file: string;
  line: number;
  match: string;
  scheme: "ECDSA secp256k1" | "ECDSA / ECDH (generic)" | "EdDSA" | "RSA" | "Diffie-Hellman";
  severity: "high" | "medium";
  recommendation: string;
}

interface Rule {
  pattern: RegExp;
  scheme: Finding["scheme"];
  severity: Finding["severity"];
  recommendation: string;
  extensions: string[];
}

const SOL = [".sol"];
const JS = [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"];
const ANY = [...SOL, ...JS, ".py", ".go", ".rs", ".java", ".kt", ".swift"];

const RULES: Rule[] = [
  {
    pattern: /\becrecover\s*\(/,
    scheme: "ECDSA secp256k1",
    severity: "high",
    extensions: SOL,
    recommendation:
      "Authorization rests on secp256k1. Gate the action with PQAuthorized._consumeAuthorization and an ML-DSA-44 key instead.",
  },
  {
    pattern: /\bECDSA\.(recover|tryRecover)\b|SignatureChecker\.isValidSignatureNow/,
    scheme: "ECDSA secp256k1",
    severity: "high",
    extensions: SOL,
    recommendation: "Replace the ECDSA check with MLDSA44Verifier via PQAuthorized; keep ECDSA only as a second factor.",
  },
  {
    pattern: /\b(signMessage|signTypedData|signTransaction|personal_sign|eth_sign)\b/,
    scheme: "ECDSA secp256k1",
    severity: "medium",
    extensions: JS,
    recommendation:
      "This signature is produced with a secp256k1 key. Sign the same payload with numlabs.evm.authorize (ML-DSA-44) for actions your contracts guard.",
  },
  {
    pattern: /\b(secp256k1|secp256r1|p256|prime256v1|createECDH|ecdsa)\b/i,
    scheme: "ECDSA / ECDH (generic)",
    severity: "high",
    extensions: ANY,
    recommendation: "Elliptic-curve signatures and key agreement fall to Shor's algorithm. Use ML-DSA for signing and ML-KEM for key exchange.",
  },
  {
    pattern: /\b(ed25519|Ed25519|tweetnacl|nacl\.sign|x25519)\b/,
    scheme: "EdDSA",
    severity: "high",
    extensions: ANY,
    recommendation: "Curve25519 is quantum-vulnerable. Use ML-DSA (signing) or ML-KEM (key exchange), optionally in a hybrid with the existing scheme.",
  },
  {
    pattern: /\b(RSA|rsa)[-_]?(PSS|OAEP|SHA|2048|3072|4096)?\b|generateKeyPair(Sync)?\(\s*["']rsa/,
    scheme: "RSA",
    severity: "high",
    extensions: ANY,
    recommendation: "RSA factoring is the canonical Shor target. Migrate signatures to ML-DSA and encryption to ML-KEM.",
  },
  {
    pattern: /\b(createDiffieHellman|DiffieHellman|diffieHellman)\b/,
    scheme: "Diffie-Hellman",
    severity: "medium",
    extensions: ANY,
    recommendation: "Finite-field and elliptic Diffie-Hellman are exposed to harvest-now-decrypt-later. Use ML-KEM-768.",
  },
];

const SKIP_DIRS = new Set(["node_modules", ".git", ".next", "dist", "build", "out", "artifacts", "cache", "coverage", "typechain-types", "lib"]);

/** Walk `root` and report every line that depends on quantum-vulnerable public-key cryptography. */
export async function scan(root: string, opts: { maxFiles?: number } = {}): Promise<Finding[]> {
  const findings: Finding[] = [];
  const maxFiles = opts.maxFiles ?? 5000;
  let seen = 0;

  async function walk(dir: string): Promise<void> {
    let entries;
    try {
      entries = await readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const e of entries) {
      if (seen >= maxFiles) return;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (!SKIP_DIRS.has(e.name) && !e.name.startsWith(".")) await walk(full);
        continue;
      }
      const ext = path.extname(e.name);
      const rules = RULES.filter((r) => r.extensions.includes(ext));
      if (rules.length === 0) continue;
      const info = await stat(full);
      if (info.size > 1_000_000) continue;
      seen++;
      const lines = (await readFile(full, "utf8")).split(/\r?\n/);
      lines.forEach((text, i) => {
        for (const r of rules) {
          const m = text.match(r.pattern);
          if (m) {
            findings.push({
              file: path.relative(root, full).replaceAll("\\", "/"),
              line: i + 1,
              match: text.trim().slice(0, 160),
              scheme: r.scheme,
              severity: r.severity,
              recommendation: r.recommendation,
            });
            break;
          }
        }
      });
    }
  }

  const s = await stat(root);
  if (s.isFile()) {
    const dir = path.dirname(root);
    await walk(dir);
    return findings.filter((f) => path.join(dir, f.file) === path.resolve(root));
  }
  await walk(root);
  return findings;
}
