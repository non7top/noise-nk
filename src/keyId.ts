import crypto from "node:crypto";
import { blake2s, DHLEN, NoiseError, requireBytes } from "./primitives.js";

// Crockford base32: no I, L, O or U, so a typed id cannot be misread.
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const ID_CHARS = 12;

/** 60 bits of the BLAKE2s hash of the hub's public key, as `XXXX-XXXX-XXXX`. It is public: knowing it grants nothing. */
export function keyId(publicKey: Buffer): string {
  requireBytes(publicKey, "a public key");
  if (publicKey.length !== DHLEN) {
    throw new NoiseError("a public key is 32 bytes");
  }
  const bits = blake2s(publicKey).readBigUInt64BE(0) >> 4n;
  let id = "";
  for (let i = 0; i < ID_CHARS; i++) {
    id += ALPHABET[Number((bits >> BigInt(55 - 5 * i)) & 31n)];
  }
  return `${id.slice(0, 4)}-${id.slice(4, 8)}-${id.slice(8)}`;
}

/** Upper-cases, drops dashes and spaces, reads O as 0 and I or L as 1. Returns null if what is left is not an id. */
export function normalizeKeyId(text: string): string | null {
  if (typeof text !== "string") {
    return null;
  }
  const bare = text.replace(/[\s-]/g, "");
  // Checked before upper-casing: toUpperCase maps some non-ASCII characters (U+00DF -> SS) onto id letters.
  if (!/^[0-9A-Za-z]*$/.test(bare)) {
    return null;
  }
  const squeezed = bare.toUpperCase().replace(/O/g, "0").replace(/[IL]/g, "1");
  if (squeezed.length !== ID_CHARS || [...squeezed].some((ch) => !ALPHABET.includes(ch))) {
    return null;
  }
  return `${squeezed.slice(0, 4)}-${squeezed.slice(4, 8)}-${squeezed.slice(8)}`;
}

/** Whether the typed id belongs to this public key. */
export function matchesKeyId(publicKey: Buffer, typed: string): boolean {
  if (!(publicKey instanceof Uint8Array) || publicKey.length !== DHLEN) {
    return false;
  }
  const wanted = normalizeKeyId(typed);
  if (wanted === null) {
    return false;
  }
  const actual = Buffer.from(keyId(publicKey));
  const given = Buffer.from(wanted);
  return crypto.timingSafeEqual(actual, given);
}
