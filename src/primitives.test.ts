import { describe, expect, it } from "vitest";
import { blake2s, CipherState, dh, hkdf2, keyPairFromPrivate, MAX_MESSAGE, NoiseError, SymmetricState } from "./primitives.js";

const hex = (value: string) => Buffer.from(value, "hex");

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
});
