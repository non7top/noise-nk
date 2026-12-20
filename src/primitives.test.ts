import crypto from "node:crypto";
import { afterEach, describe, expect, it, vi } from "vitest";
import { blake2s, CipherState, dh, hkdf2, keyPairFromPrivate, MAX_MESSAGE, NoiseError, SymmetricState } from "./primitives.js";

const hex = (value: string) => Buffer.from(value, "hex");

describe("NoiseError", () => {
  it("is named NoiseError and is still an Error", () => {
    const error = new NoiseError("x");
    expect(error.name).toBe("NoiseError");
    expect(error).toBeInstanceOf(Error);
    expect(String(error)).toBe("NoiseError: x");
  });
});

describe("blake2s (RFC 7693 Appendix B)", () => {
  it("matches the standard empty-input and 'abc' test vectors", () => {
    expect(blake2s(Buffer.alloc(0)).toString("hex")).toBe(
      "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9",
    );
    expect(blake2s(Buffer.from("abc", "ascii")).toString("hex")).toBe(
      "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982",
    );
  });

  it("hashes multiple parts identically to their concatenation", () => {
    const a = Buffer.from("Noise_NK_");
    const b = Buffer.from("25519_ChaChaPoly_BLAKE2s");
    expect(blake2s(a, b)).toEqual(blake2s(Buffer.concat([a, b])));
  });
});

describe("X25519 (RFC 7748)", () => {
  it("matches Section 6.1 Alice and Bob public keys and shared secret", () => {
    const alicePriv = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const alicePub = hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a");
    const bobPriv = hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb");
    const bobPub = hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f");
    const shared = hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742");

    const alice = keyPairFromPrivate(alicePriv);
    const bob = keyPairFromPrivate(bobPriv);
    expect(alice.publicKey).toEqual(alicePub);
    expect(bob.publicKey).toEqual(bobPub);
    expect(dh(alice.privateKey, bob.publicKey)).toEqual(shared);
    expect(dh(bob.privateKey, alice.publicKey)).toEqual(shared);
  });

  it("matches Section 5.2 scalar multiplication test vector", () => {
    const scalar = hex("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    const uCoord = hex("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    const expected = hex("c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552");

    expect(dh(scalar, uCoord)).toEqual(expected);
  });

  it("rejects all Curve25519 low-order points and wrong-length keys", () => {
    const scalar = hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a");
    const lowOrderPoints = [
      Buffer.alloc(32, 0),
      hex(`01${"00".repeat(31)}`),
      hex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
      hex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
      hex(`ec${"ff".repeat(30)}7f`),
      hex(`ed${"ff".repeat(30)}7f`),
      hex(`ee${"ff".repeat(30)}7f`),
      hex(`ee${"ff".repeat(31)}`),
    ];
    for (const point of lowOrderPoints) {
      expect(() => dh(scalar, point)).toThrow(NoiseError);
    }
    expect(() => dh(Buffer.alloc(31), Buffer.alloc(32))).toThrow(NoiseError);
    expect(() => dh(scalar, Buffer.alloc(31))).toThrow(NoiseError);
  });

  it("rejects strings where bytes are expected, even ones with the right length", () => {
    const text = "a".repeat(32) as unknown as Buffer;
    expect(() => keyPairFromPrivate(text)).toThrow(NoiseError);
    expect(() => dh(text, Buffer.alloc(32, 9))).toThrow(NoiseError);
    expect(() => dh(Buffer.alloc(32, 9), text)).toThrow(NoiseError);
  });
});

describe("hkdf2", () => {
  it("matches independent Python hmac-blake2s reference outputs", () => {
    const ck = hex(`4a6f686e2047616c74${"00".repeat(23)}`);
    const ikm = hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");

    const [k1, k2] = hkdf2(ck, ikm);
    expect(k1.toString("hex")).toBe("e6fc7eb2008aca2659e934bd486489b4004f8c47e41b932f5065110baa3961f5");
    expect(k2.toString("hex")).toBe("883ecf2228ec3efa537fa122ccd098cfb3beb5a13e0daaed745945b6d89fc7f8");

    const [s1, s2] = hkdf2(ck, Buffer.alloc(0));
    expect(s1.toString("hex")).toBe("7ead83e01b7d270070b412c6daf9177895b7f045424ba0a093022f37abde21c1");
    expect(s2.toString("hex")).toBe("cf8455c4bf46c0ccd129e9a126cc52bdc7e74cff8e1da804f8cbf99da1d1c06d");
  });
});

describe("CipherState", () => {
  const key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
  const aad = hex("50515253c0c1c2c3c4c5c6c7");
  const plaintext = Buffer.from(
    "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
  );

  it("matches independent Python ChaCha20-Poly1305 outputs for nonces 0, 1 and 2^64 - 2", () => {
    const sender = new CipherState(key);
    const receiver = new CipherState(key);

    const c0 = sender.encrypt(aad, plaintext);
    expect(c0.toString("hex")).toBe(
      "663d7ec45b29ceaaa35505b8c1b3d94613a50fd7e315a748d35a378670746af867ab3404fe7b7655b904162b408190f3f8c781815bb8724e4ac22ea6351d38468cd370aa8ffb19e96edc915893cc6e1861c2af01ab0fb02df97ea145499bb87d44ec7d738272327290570a03658b27b116665c21ea189f9450ff121509fd8142befc",
    );
    expect(receiver.decrypt(aad, c0)).toEqual(plaintext);

    const c1 = sender.encrypt(aad, plaintext);
    expect(c1.toString("hex")).toBe(
      "af7010641b0c07870c61fa51ef1af2867c2249b03f466826b4fc74ef71d8eebc3d7d03d408fbc5a69c28a1f237a6be6387273db104002a892278305905a3c55845adcffe878ddbe19d2115ab93a373ac405212f8baf098ce405cb46395c59b5213cd6afa4dea5ed377ecb2bfa4cfdce9716109473dbdcf154e6e253e747918368410",
    );
    expect(receiver.decrypt(aad, c1)).toEqual(plaintext);

    const maxValid = 2n ** 64n - 2n;
    (sender as unknown as { nonce: bigint }).nonce = maxValid;
    (receiver as unknown as { nonce: bigint }).nonce = maxValid;
    const cMax = sender.encrypt(aad, plaintext);
    expect(cMax.toString("hex")).toBe(
      "526a608778718850e057bc720c581fd73fc666ef8bfec1956b51f9d8faaeecc51da5a97de07bd489da5e053ff8bf4aa3b841bbe571eb2d60114404280ae1c0863234e79998729753ff3bedbbf8109867d1f7129cd4ac350531894e7b752ce82997794c8dcda522fba91fe9da422a24f30027e11661c47286415a7261b38637d7c4c3",
    );
    expect(receiver.decrypt(aad, cMax)).toEqual(plaintext);

    expect(() => sender.encrypt(aad, plaintext)).toThrow(NoiseError);
    expect(() => receiver.decrypt(aad, cMax)).toThrow(NoiseError);
  });

  it("matches RFC 8439 Appendix A.5, whose nonce is 32 zero bits and a counter, and leaves the counter alone on a bad tag", () => {
    const a5Key = hex("1c9240a5eb55d38af333888604f6b5f0473917c1402b80099dca5cbc207075c0");
    const a5Aad = hex("f33388860000000000004e91");
    const a5Counter = 0x0807060504030201n;
    const a5Sealed = hex(
      "64a0861575861af460f062c79be643bd5e805cfd345cf389f108670ac76c8cb24c6cfc18755d43eea09ee94e382d26b0bdb7b73c321b0100d4f03b7f355894cf332f830e710b97ce98c8a84abd0b948114ad176e008d33bd60f982b1ff37c8559797a06ef4f0ef61c186324e2b3506383606907b6a7c02b0f9f6157b53c867e4b9166c767b804d46a59b5216cde7a4e99040c5a40433225ee282a1b0a06c523eaf4534d7f83fa1155b0047718cbc546a0d072b04b3564eea1b422273f548271a0bb2316053fa76991955ebd63159434ecebb4e466dae5a1073a6727627097a1049e617d91d361094fa68f0ff77987130305beaba2eda04df997b714d6c6f2c29a6ad5cb4022b02709b" +
        "eead9d67890cbb22392336fea1851f38",
    );
    const a5Plaintext = hex(
      "496e7465726e65742d4472616674732061726520647261667420646f63756d656e74732076616c696420666f722061206d6178696d756d206f6620736978206d6f6e74687320616e64206d617920626520757064617465642c207265706c616365642c206f72206f62736f6c65746564206279206f7468657220646f63756d656e747320617420616e792074696d652e20497420697320696e617070726f70726961746520746f2075736520496e7465726e65742d447261667473206173207265666572656e6365206d6174657269616c206f7220746f2063697465207468656d206f74686572207468616e206173202fe2809c776f726b20696e2070726f67726573732e2fe2809d",
    );

    const receiver = new CipherState(a5Key);
    (receiver as unknown as { nonce: bigint }).nonce = a5Counter;
    const forged = Buffer.from(a5Sealed);
    forged[forged.length - 1] ^= 1;
    expect(() => receiver.decrypt(a5Aad, forged)).toThrow(NoiseError);
    expect((receiver as unknown as { nonce: bigint }).nonce).toBe(a5Counter);
    expect(receiver.decrypt(a5Aad, a5Sealed)).toEqual(a5Plaintext);
    expect((receiver as unknown as { nonce: bigint }).nonce).toBe(a5Counter + 1n);

    const sender = new CipherState(a5Key);
    (sender as unknown as { nonce: bigint }).nonce = a5Counter;
    expect(sender.encrypt(a5Aad, a5Plaintext)).toEqual(a5Sealed);
  });

  it("handles empty plaintext and rejects wrong AAD or unkeyed oversize payloads", () => {
    const sender = new CipherState(key);
    const receiver = new CipherState(key);

    const sealed = sender.encrypt(aad, Buffer.alloc(0));
    expect(sealed.toString("hex")).toBe("633c7dbf5d6cdc06460205249c2ef752");
    expect(() => receiver.decrypt(Buffer.alloc(0), sealed)).toThrow(NoiseError);
    expect(receiver.decrypt(aad, sealed)).toEqual(Buffer.alloc(0));

    const empty = new CipherState(null);
    expect(() => empty.encrypt(aad, Buffer.alloc(MAX_MESSAGE + 1))).toThrow(NoiseError);
    expect(() => empty.decrypt(aad, Buffer.alloc(MAX_MESSAGE + 1))).toThrow(NoiseError);

    const keyCopy = Buffer.from(key);
    const destroyed = new CipherState(keyCopy);
    destroyed.destroy();
    expect(keyCopy).toEqual(Buffer.alloc(32));
    expect(destroyed.hasKey).toBe(false);
    expect(() => destroyed.encrypt(aad, Buffer.from("x"))).toThrow(NoiseError);
    expect(() => destroyed.decrypt(aad, sealed)).toThrow(NoiseError);
    expect(() => destroyed.clone()).toThrow(NoiseError);
  });
});

describe("SymmetricState", () => {
  it("zero-pads protocol names up to 32 bytes and clones independently", () => {
    const short = new SymmetricState("Noise_NK_short");
    expect(short.h).toEqual(Buffer.concat([Buffer.from("Noise_NK_short", "ascii"), Buffer.alloc(18)]));

    const ikm = Buffer.alloc(32, 7);
    short.mixKey(ikm);
    const baseline = short.clone();

    const mutated = short.clone();
    mutated.mixHash(Buffer.from("extra"));
    mutated.mixKey(Buffer.alloc(32, 9));
    mutated.encryptAndHash(Buffer.from("diverged"));

    expect(short.h).not.toEqual(mutated.h);
    expect(short.encryptAndHash(Buffer.from("payload"))).toEqual(baseline.encryptAndHash(Buffer.from("payload")));
    expect(short.h).toEqual(baseline.h);

    const expectedH = Buffer.from(short.h);
    short.destroy();
    expect(short.h).toEqual(expectedH);
    expect((short as unknown as { ck: Buffer }).ck).toEqual(Buffer.alloc(32));
    expect(() => short.encryptAndHash(Buffer.from("after destroy"))).toThrow(NoiseError);
  });

  it("refuses every operation after destroy, and destroy can be repeated", () => {
    const state = new SymmetricState("Noise_NK_short");
    state.mixKey(Buffer.alloc(32, 7));
    state.destroy();
    state.destroy();

    expect(() => state.mixHash(Buffer.from("x"))).toThrow(NoiseError);
    expect(() => state.mixKey(Buffer.alloc(32, 1))).toThrow(NoiseError);
    expect(() => state.encryptAndHash(Buffer.from("x"))).toThrow(NoiseError);
    expect(() => state.decryptAndHash(Buffer.alloc(16))).toThrow(NoiseError);
    expect(() => state.split()).toThrow(NoiseError);
    expect(() => state.clone()).toThrow(NoiseError);
  });
});

describe("transient secrets are zeroed", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  function record(name: "createPrivateKey" | "createHmac", pick: (args: unknown[]) => Buffer): Buffer[] {
    const seen: Buffer[] = [];
    const real = crypto[name] as (...args: unknown[]) => unknown;
    vi.spyOn(crypto, name).mockImplementation(((...args: unknown[]) => {
      seen.push(pick(args));
      return real.apply(crypto, args);
    }) as never);
    return seen;
  }

  it("zeroes the PKCS#8 copy of a private key in keyPairFromPrivate and dh", () => {
    const priv = Buffer.alloc(32, 5);
    const pub = keyPairFromPrivate(Buffer.alloc(32, 6)).publicKey;
    const ders = record("createPrivateKey", (args) => (args[0] as { key: Buffer }).key);
    keyPairFromPrivate(priv);
    dh(priv, pub);
    expect(ders).toHaveLength(2);
    for (const der of ders) {
      expect(der).toEqual(Buffer.alloc(48));
    }
    expect(priv).toEqual(Buffer.alloc(32, 5));
  });

  it("zeroes the HKDF pseudo-random key but not the caller's chaining key", () => {
    const keys = record("createHmac", (args) => args[1] as Buffer);
    hkdf2(Buffer.alloc(32, 1), Buffer.alloc(32, 2));
    expect(keys).toHaveLength(3);
    expect(keys[0]).toEqual(Buffer.alloc(32, 1));
    expect(keys[1]).toEqual(Buffer.alloc(32));
    expect(keys[2]).toEqual(Buffer.alloc(32));
  });

  it("zeroes the input of mixKey and still derives from it", () => {
    const input = Buffer.alloc(32, 7);
    const reference = new SymmetricState("Noise_NK_short");
    reference.mixKey(Buffer.alloc(32, 7));
    const state = new SymmetricState("Noise_NK_short");
    state.mixKey(input);
    expect(input).toEqual(Buffer.alloc(32));
    expect(state.encryptAndHash(Buffer.from("x"))).toEqual(reference.encryptAndHash(Buffer.from("x")));
  });
});
