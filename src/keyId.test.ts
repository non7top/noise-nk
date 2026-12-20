import { describe, expect, it } from "vitest";
import { generateKeyPair, keyId, matchesKeyId, NoiseError, normalizeKeyId } from "./index.js";

describe("keyId", () => {
  it("is three groups of four characters from the unambiguous alphabet", () => {
    expect(keyId(generateKeyPair().publicKey)).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
  });

  it("is stable for a key and differs between keys", () => {
    const a = generateKeyPair().publicKey;
    const b = generateKeyPair().publicKey;
    expect(keyId(a)).toBe(keyId(a));
    expect(keyId(a)).not.toBe(keyId(b));
  });

  it("is the first 60 bits of the BLAKE2s hash of a known key", () => {
    // blake2s of 32 zero bytes starts 320b5ea99e653bc; expected value computed with a separate Python implementation.
    expect(keyId(Buffer.alloc(32))).toBe("685N-XACY-CMXW");
  });

  it("rejects wrong-length keys", () => {
    expect(() => keyId(Buffer.alloc(0))).toThrow(NoiseError);
    expect(() => keyId(Buffer.alloc(31))).toThrow(NoiseError);
    expect(() => keyId(Buffer.alloc(44))).toThrow(NoiseError);
  });
});

describe("normalizeKeyId", () => {
  it("accepts any case, spaces, missing dashes and the look-alike letters", () => {
    expect(normalizeKeyId("685n xacy cmxw")).toBe("685N-XACY-CMXW");
    expect(normalizeKeyId("685NXACYCMXW")).toBe("685N-XACY-CMXW");
    expect(normalizeKeyId("o1o1-0000-0000")).toBe("0101-0000-0000");
    expect(normalizeKeyId("L111-0000-0000")).toBe("1111-0000-0000");
  });

  it("rejects the wrong length and characters outside the alphabet", () => {
    expect(normalizeKeyId("685N-XACY")).toBeNull();
    expect(normalizeKeyId("685N-XACY-CMXWX")).toBeNull();
    expect(normalizeKeyId("685N-XACY-CMX!")).toBeNull();
    expect(normalizeKeyId("685N-XACY-CMXU")).toBeNull();
    expect(normalizeKeyId("")).toBeNull();
  });

  it("rejects non-ASCII characters that upper-case onto id letters", () => {
    // Code points, not literals: sharp s and the fi ligature (each upper-cases to two letters), dotless i, long s, Kelvin sign.
    const cases: [codePoint: number, zeros: number][] = [
      [0xdf, 10],
      [0xfb01, 10],
      [0x131, 11],
      [0x17f, 11],
      [0x212a, 11],
    ];
    for (const [codePoint, zeros] of cases) {
      expect(normalizeKeyId("0".repeat(zeros) + String.fromCodePoint(codePoint))).toBeNull();
    }
  });
});

describe("matchesKeyId", () => {
  it("accepts the id of the key however it was typed", () => {
    const key = generateKeyPair().publicKey;
    const id = keyId(key);
    expect(matchesKeyId(key, id)).toBe(true);
    expect(matchesKeyId(key, id.toLowerCase().replaceAll("-", " "))).toBe(true);
  });

  it("rejects another key's id, a one-character change and junk", () => {
    const key = generateKeyPair().publicKey;
    const other = generateKeyPair().publicKey;
    const id = keyId(key);
    const changed = `${id.slice(0, -1)}${id.endsWith("0") ? "1" : "0"}`;
    expect(matchesKeyId(key, keyId(other))).toBe(false);
    expect(matchesKeyId(key, changed)).toBe(false);
    expect(matchesKeyId(key, "not an id")).toBe(false);
    expect(matchesKeyId(Buffer.alloc(0), id)).toBe(false);
    expect(matchesKeyId(Buffer.alloc(31), id)).toBe(false);
    expect(matchesKeyId(Buffer.alloc(44), id)).toBe(false);
  });
});
