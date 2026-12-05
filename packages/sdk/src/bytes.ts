export type Bytes = Uint8Array;
export type Hex = `0x${string}`;
/** Strings starting with 0x are read as hex; any other string is UTF-8. */
export type BytesLike = Uint8Array | string;

export function bytesToHex(b: Uint8Array): Hex {
  let s = "0x";
  for (const x of b) s += x.toString(16).padStart(2, "0");
  return s as Hex;
}

export function hexToBytes(hex: string): Uint8Array {
  const h = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (h.length % 2 !== 0 || /[^0-9a-fA-F]/.test(h)) throw new Error("invalid hex string");
  const out = new Uint8Array(h.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function toBytes(v: BytesLike): Uint8Array {
  if (v instanceof Uint8Array) return v;
  if (typeof v === "string") return v.startsWith("0x") ? hexToBytes(v) : new TextEncoder().encode(v);
  throw new TypeError("expected Uint8Array or string");
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/** Big-endian 32-byte encoding, as in abi.encode(uint256). */
export function uint256(v: bigint): Uint8Array {
  if (v < 0n || v >= 1n << 256n) throw new RangeError("uint256 out of range");
  const out = new Uint8Array(32);
  for (let i = 31; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  return out;
}
