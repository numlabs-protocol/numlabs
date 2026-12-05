import { mkdir, readFile, writeFile, chmod } from "node:fs/promises";
import path from "node:path";
import { Numlabs, bytesToHex, type SignatureScheme, type Hex } from "@numlabs/sdk";

/**
 * A local keystore so agents can sign by keyId without ever seeing secret material.
 * Seeds are written to `<dir>/keys.json` with 0600 permissions where the OS supports it.
 */
export class Keystore {
  readonly file: string;

  constructor(dir = process.env.NUMLABS_KEYSTORE ?? path.join(process.cwd(), ".numlabs")) {
    this.file = path.join(dir, "keys.json");
  }

  async #load(): Promise<Record<string, { scheme: SignatureScheme; seed: Hex; label?: string }>> {
    try {
      return JSON.parse(await readFile(this.file, "utf8"));
    } catch {
      return {};
    }
  }

  async #save(data: object) {
    await mkdir(path.dirname(this.file), { recursive: true });
    await writeFile(this.file, JSON.stringify(data, null, 2));
    await chmod(this.file, 0o600).catch(() => {});
  }

  async create(scheme: SignatureScheme = "ml-dsa-44", label?: string) {
    const signer = new Numlabs({ scheme }).createSigner();
    const keys = await this.#load();
    keys[signer.keyId] = { scheme, seed: bytesToHex(signer.seed!), label };
    await this.#save(keys);
    return { keyId: signer.keyId, scheme, publicKey: signer.publicKeyHex, label };
  }

  async signer(keyId: string) {
    const entry = (await this.#load())[keyId];
    if (!entry) throw new Error(`no key ${keyId} in ${this.file}`);
    const numlabs = new Numlabs({ scheme: entry.scheme });
    return { numlabs, signer: numlabs.createSigner(entry.seed) };
  }

  async list() {
    const keys = await this.#load();
    return Object.entries(keys).map(([keyId, k]) => ({ keyId, scheme: k.scheme, label: k.label }));
  }
}
