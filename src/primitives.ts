import crypto from "node:crypto";

export const DHLEN = 32;
export const TAGLEN = 16;
export const MAX_MESSAGE = 65535;

export class NoiseError extends Error {
  override name = "NoiseError";
}

/** A string has a `length` too, but in UTF-16 units; every byte argument goes through this before its length is trusted. */
export function requireBytes(value: unknown, what: string): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new NoiseError(`${what} must be a Buffer or Uint8Array`);
  }
}

const PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const EMPTY = Buffer.alloc(0);

export interface KeyPair {
  publicKey: Buffer;
  privateKey: Buffer;
}

function privateKeyObject(privateKey: Buffer): crypto.KeyObject {
  const der = Buffer.concat([PKCS8_PREFIX, privateKey]);
  try {
    return crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  } finally {
    der.fill(0);
  }
}

export function keyPairFromPrivate(privateKey: Buffer): KeyPair {
  requireBytes(privateKey, "a private key");
  if (privateKey.length !== DHLEN) {
    throw new NoiseError("a private key is 32 bytes");
  }
  const key = privateKeyObject(privateKey);
  const spki = crypto.createPublicKey(key).export({ format: "der", type: "spki" });
  return { privateKey: Buffer.from(privateKey), publicKey: Buffer.from(spki.subarray(spki.length - DHLEN)) };
}

export function generateKeyPair(): KeyPair {
  return keyPairFromPrivate(crypto.randomBytes(DHLEN));
}

export function dh(privateKey: Buffer, publicKey: Buffer): Buffer {
  requireBytes(privateKey, "a private key");
  requireBytes(publicKey, "a public key");
  if (privateKey.length !== DHLEN) {
    throw new NoiseError("a private key is 32 bytes");
  }
  if (publicKey.length !== DHLEN) {
    throw new NoiseError("a public key is 32 bytes");
  }
  let secret: Buffer;
  try {
    secret = crypto.diffieHellman({
      privateKey: privateKeyObject(privateKey),
      publicKey: crypto.createPublicKey({ key: Buffer.concat([SPKI_PREFIX, publicKey]), format: "der", type: "spki" }),
    });
  } catch {
    throw new NoiseError("the peer sent an unusable public key");
  }
  if (crypto.timingSafeEqual(secret, Buffer.alloc(DHLEN))) {
    throw new NoiseError("the peer sent a low-order public key");
  }
  return secret;
}

/** The Noise HASH: 32-byte BLAKE2s. */
export function blake2s(...parts: Buffer[]): Buffer {
  const hash = crypto.createHash("blake2s256");
  for (const part of parts) {
    hash.update(part);
  }
  return hash.digest();
}

function hmac(key: Buffer, ...parts: Buffer[]): Buffer {
  const mac = crypto.createHmac("blake2s256", key);
  for (const part of parts) {
    mac.update(part);
  }
  return mac.digest();
}

/** The Noise HKDF: chaining key and input material in, two keys out. */
export function hkdf2(chainingKey: Buffer, input: Buffer): [Buffer, Buffer] {
  const temp = hmac(chainingKey, input);
  const first = hmac(temp, Buffer.from([1]));
  const second = hmac(temp, first, Buffer.from([2]));
  temp.fill(0);
  return [first, second];
}

const MAX_NONCE = 2n ** 64n - 1n;

/** ChaChaPoly with the nonce as 32 zero bits and the 64-bit counter little-endian; the counter moves only on success. */
export class CipherState {
  private nonce = 0n;
  private destroyed = false;

  constructor(private key: Buffer | null) {}

  get hasKey(): boolean {
    return !this.destroyed && this.key !== null;
  }

  clone(): CipherState {
    if (this.destroyed) {
      throw new NoiseError("cipher state destroyed");
    }
    const copy = new CipherState(this.key ? Buffer.from(this.key) : null);
    copy.nonce = this.nonce;
    return copy;
  }

  destroy(): void {
    this.key?.fill(0);
    this.key = null;
    this.destroyed = true;
  }

  private iv(): Buffer {
    if (this.nonce === MAX_NONCE) {
      throw new NoiseError("nonce space exhausted; start a new session");
    }
    const iv = Buffer.alloc(12);
    iv.writeBigUInt64LE(this.nonce, 4);
    return iv;
  }

  encrypt(ad: Buffer, plaintext: Buffer): Buffer {
    if (this.destroyed) {
      throw new NoiseError("cipher state destroyed");
    }
    requireBytes(ad, "associated data");
    requireBytes(plaintext, "a plaintext");
    if (!this.key) {
      if (plaintext.length > MAX_MESSAGE) {
        throw new NoiseError("message too long");
      }
      return plaintext;
    }
    if (plaintext.length + TAGLEN > MAX_MESSAGE) {
      throw new NoiseError("message too long");
    }
    const cipher = crypto.createCipheriv("chacha20-poly1305", this.key, this.iv(), { authTagLength: TAGLEN });
    cipher.setAAD(ad, { plaintextLength: plaintext.length });
    const out = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
    this.nonce++;
    return out;
  }

  decrypt(ad: Buffer, ciphertext: Buffer): Buffer {
    if (this.destroyed) {
      throw new NoiseError("cipher state destroyed");
    }
    requireBytes(ad, "associated data");
    requireBytes(ciphertext, "a ciphertext");
    if (!this.key) {
      if (ciphertext.length > MAX_MESSAGE) {
        throw new NoiseError("bad message length");
      }
      return ciphertext;
    }
    if (ciphertext.length < TAGLEN || ciphertext.length > MAX_MESSAGE) {
      throw new NoiseError("bad message length");
    }
    const body = ciphertext.subarray(0, ciphertext.length - TAGLEN);
    const decipher = crypto.createDecipheriv("chacha20-poly1305", this.key, this.iv(), { authTagLength: TAGLEN });
    decipher.setAuthTag(ciphertext.subarray(ciphertext.length - TAGLEN));
    decipher.setAAD(ad, { plaintextLength: body.length });
    let plaintext: Buffer;
    try {
      plaintext = Buffer.concat([decipher.update(body), decipher.final()]);
    } catch {
      throw new NoiseError("message failed authentication");
    }
    this.nonce++;
    return plaintext;
  }
}

export class SymmetricState {
  h: Buffer;
  private ck: Buffer;
  private cipher: CipherState;
  private destroyed = false;

  constructor(init: string | { h: Buffer; ck: Buffer; cipher: CipherState }) {
    if (typeof init === "string") {
      const name = Buffer.from(init, "ascii");
      this.h = name.length <= 32 ? Buffer.concat([name, Buffer.alloc(32 - name.length)]) : blake2s(name);
      this.ck = Buffer.from(this.h);
      this.cipher = new CipherState(null);
    } else {
      this.h = Buffer.from(init.h);
      this.ck = Buffer.from(init.ck);
      this.cipher = init.cipher.clone();
    }
  }

  private assertLive(): void {
    if (this.destroyed) {
      throw new NoiseError("symmetric state destroyed");
    }
  }

  clone(): SymmetricState {
    this.assertLive();
    return new SymmetricState({ h: this.h, ck: this.ck, cipher: this.cipher });
  }

  mixHash(data: Buffer): void {
    this.assertLive();
    this.h = blake2s(this.h, data);
  }

  /** Zeroes `input` once it is mixed in: it is a fresh DH output the caller no longer needs. */
  mixKey(input: Buffer): void {
    this.assertLive();
    const [ck, key] = hkdf2(this.ck, input);
    input.fill(0);
    this.ck.fill(0);
    this.ck = ck;
    this.cipher.destroy();
    this.cipher = new CipherState(key);
  }

  destroy(): void {
    this.ck.fill(0);
    this.cipher.destroy();
    this.destroyed = true;
  }

  encryptAndHash(plaintext: Buffer): Buffer {
    this.assertLive();
    const ciphertext = this.cipher.encrypt(this.h, plaintext);
    this.mixHash(ciphertext);
    return ciphertext;
  }

  decryptAndHash(ciphertext: Buffer): Buffer {
    this.assertLive();
    const plaintext = this.cipher.decrypt(this.h, ciphertext);
    this.mixHash(ciphertext);
    return plaintext;
  }

  split(): [CipherState, CipherState] {
    this.assertLive();
    const [first, second] = hkdf2(this.ck, EMPTY);
    return [new CipherState(first), new CipherState(second)];
  }
}
