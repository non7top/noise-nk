import crypto from "node:crypto";
import {
  type CipherState,
  DHLEN,
  dh,
  generateKeyPair,
  type KeyPair,
  keyPairFromPrivate,
  MAX_MESSAGE,
  NoiseError,
  SymmetricState,
  TAGLEN,
} from "./primitives.js";

export const PROTOCOL_NAME = "Noise_NK_25519_ChaChaPoly_BLAKE2s";

const EMPTY = Buffer.alloc(0);

function asBuffer(value: unknown, label: string): Buffer {
  if (!(value instanceof Uint8Array)) {
    throw new NoiseError(`${label} must be a Buffer or Uint8Array`);
  }
  return Buffer.isBuffer(value) ? value : Buffer.from(value.buffer, value.byteOffset, value.byteLength);
}

/** Keys for the two directions once the handshake is done. Messages carry no associated data. */
export class Session {
  constructor(
    private readonly sending: CipherState,
    private readonly receiving: CipherState,
    /** Both sides compute the same value; comparing it out of band detects a splice. */
    readonly handshakeHash: Buffer,
  ) {}

  encrypt(plaintext: Buffer): Buffer {
    return this.sending.encrypt(EMPTY, asBuffer(plaintext, "plaintext"));
  }

  decrypt(ciphertext: Buffer): Buffer {
    return this.receiving.decrypt(EMPTY, asBuffer(ciphertext, "ciphertext"));
  }

  /** Zero the transport keys and reject further messages. */
  close(): void {
    this.sending.destroy();
    this.receiving.destroy();
  }
}

export interface InitiatorOptions {
  /** The hub's public key, already pinned by the user. */
  remoteStatic: Buffer;
  prologue?: Buffer;
  /**
   * For test vectors only. Never set this in production: a reused ephemeral key
   * repeats the message-1 key and nonce, and Noise spec section 14 states
   * ephemeral keys must never be reused.
   */
  ephemeral?: KeyPair;
}

export interface ResponderOptions {
  staticKey: KeyPair;
  prologue?: Buffer;
  /**
   * For test vectors only. Never set this in production: a reused ephemeral key
   * repeats the message-1 key and nonce, and Noise spec section 14 states
   * ephemeral keys must never be reused.
   */
  ephemeral?: KeyPair;
}

function start(prologue: Buffer | undefined, responderStatic: Buffer): SymmetricState {
  const state = new SymmetricState(PROTOCOL_NAME);
  state.mixHash(prologue ?? EMPTY);
  state.mixHash(responderStatic);
  return state;
}

const MIN_HANDSHAKE_MESSAGE = DHLEN + TAGLEN;
const MAX_HANDSHAKE_PAYLOAD = MAX_MESSAGE - MIN_HANDSHAKE_MESSAGE;

function checkSize(message: Buffer): void {
  if (message.length > MAX_MESSAGE) {
    throw new NoiseError("handshake message too long");
  }
}

function validateKeyPair(pair: KeyPair, role: string): KeyPair {
  if (!pair || typeof pair !== "object") {
    throw new NoiseError(`${role} key pair must be an object with 32-byte keys`);
  }
  const privateKey = asBuffer(pair.privateKey, `${role} private key`);
  const publicKey = asBuffer(pair.publicKey, `${role} public key`);
  if (privateKey.length !== DHLEN || publicKey.length !== DHLEN) {
    throw new NoiseError(`${role} key pair must be 32 bytes each`);
  }
  const derived = keyPairFromPrivate(privateKey);
  if (!crypto.timingSafeEqual(derived.publicKey, publicKey)) {
    throw new NoiseError(`${role} public key does not match private key`);
  }
  return derived;
}

function mixDh(state: SymmetricState, privateKey: Buffer, publicKey: Buffer): void {
  const shared = dh(privateKey, publicKey);
  try {
    state.mixKey(shared);
  } finally {
    shared.fill(0);
  }
}

/** The client side: anonymous, and it knows the hub's static key beforehand. */
export class NkInitiator {
  private state: SymmetricState | null;
  private readonly remoteStatic: Buffer;
  private readonly e: KeyPair;
  private step: "start" | "sent" | "done" | "failed" = "start";
  private session: Session | null = null;

  constructor(options: InitiatorOptions) {
    if (!options || typeof options !== "object") {
      throw new NoiseError("initiator options must be an object");
    }
    const remoteStatic = asBuffer(options.remoteStatic, "remoteStatic");
    if (remoteStatic.length !== DHLEN) {
      throw new NoiseError("the hub's public key is 32 bytes");
    }
    const prologue = options.prologue === undefined ? undefined : asBuffer(options.prologue, "prologue");
    this.remoteStatic = Buffer.from(remoteStatic);
    this.state = start(prologue, this.remoteStatic);
    this.e = options.ephemeral !== undefined ? validateKeyPair(options.ephemeral, "ephemeral") : generateKeyPair();
  }

  private fail(): void {
    this.e.privateKey.fill(0);
    this.state?.destroy();
    this.state = null;
    this.step = "failed";
  }

  /** -> e, es */
  writeMessage1(payload: Buffer = EMPTY): Buffer {
    if (this.step === "failed") {
      throw new NoiseError("the handshake failed");
    }
    if (this.step !== "start" || !this.state) {
      throw new NoiseError("message 1 was already written");
    }
    const data = asBuffer(payload, "payload");
    if (data.length > MAX_HANDSHAKE_PAYLOAD) {
      throw new NoiseError("handshake message too long");
    }
    const next = this.state.clone();
    try {
      next.mixHash(this.e.publicKey);
      mixDh(next, this.e.privateKey, this.remoteStatic);
      const message = Buffer.concat([this.e.publicKey, next.encryptAndHash(data)]);
      checkSize(message);
      this.state.destroy();
      this.state = next;
      this.step = "sent";
      return message;
    } catch (error) {
      next.destroy();
      this.fail();
      throw error;
    }
  }

  /** <- e, ee; returns the hub's payload. */
  readMessage2(message: Buffer): Buffer {
    if (this.step === "failed") {
      throw new NoiseError("the handshake failed");
    }
    if (this.step === "done") {
      throw new NoiseError("the handshake is already complete");
    }
    if (this.step !== "sent" || !this.state) {
      throw new NoiseError("message 1 has not been written");
    }
    const input = asBuffer(message, "message");
    let next: SymmetricState | null = null;
    try {
      checkSize(input);
      if (input.length < MIN_HANDSHAKE_MESSAGE) {
        throw new NoiseError("handshake message too short");
      }
      next = this.state.clone();
      const re = input.subarray(0, DHLEN);
      next.mixHash(re);
      mixDh(next, this.e.privateKey, re);
      const payload = next.decryptAndHash(input.subarray(DHLEN));
      const [sending, receiving] = next.split();
      const handshakeHash = Buffer.from(next.h);
      this.e.privateKey.fill(0);
      this.state.destroy();
      next.destroy();
      this.state = null;
      this.session = new Session(sending, receiving, handshakeHash);
      this.step = "done";
      return payload;
    } catch (error) {
      next?.destroy();
      this.fail();
      throw error;
    }
  }

  get complete(): Session {
    if (this.step === "failed") {
      throw new NoiseError("the handshake failed");
    }
    if (!this.session) {
      throw new NoiseError("the handshake is not finished");
    }
    return this.session;
  }
}

/** The hub side: it holds the static key, and learns nothing about the client. */
export class NkResponder {
  private state: SymmetricState | null;
  private readonly staticKey: KeyPair;
  private readonly e: KeyPair;
  private step: "start" | "read" | "done" | "failed" = "start";
  private re: Buffer = EMPTY;
  private session: Session | null = null;

  constructor(options: ResponderOptions) {
    if (!options || typeof options !== "object") {
      throw new NoiseError("responder options must be an object");
    }
    const prologue = options.prologue === undefined ? undefined : asBuffer(options.prologue, "prologue");
    const staticKey = validateKeyPair(options.staticKey, "static");
    try {
      this.e = options.ephemeral !== undefined ? validateKeyPair(options.ephemeral, "ephemeral") : generateKeyPair();
    } catch (error) {
      staticKey.privateKey.fill(0);
      throw error;
    }
    this.staticKey = staticKey;
    this.state = start(prologue, this.staticKey.publicKey);
  }

  private fail(): void {
    this.staticKey.privateKey.fill(0);
    this.e.privateKey.fill(0);
    this.state?.destroy();
    this.state = null;
    this.re = EMPTY;
    this.step = "failed";
  }

  /** -> e, es; returns the client's payload. Fails if the client was not talking to this key. */
  readMessage1(message: Buffer): Buffer {
    if (this.step === "failed") {
      throw new NoiseError("the handshake failed");
    }
    if (this.step !== "start" || !this.state) {
      throw new NoiseError("message 1 was already read");
    }
    const input = asBuffer(message, "message");
    let next: SymmetricState | null = null;
    try {
      checkSize(input);
      if (input.length < MIN_HANDSHAKE_MESSAGE) {
        throw new NoiseError("handshake message too short");
      }
      next = this.state.clone();
      const re = Buffer.from(input.subarray(0, DHLEN));
      next.mixHash(re);
      mixDh(next, this.staticKey.privateKey, re);
      const payload = next.decryptAndHash(input.subarray(DHLEN));
      this.staticKey.privateKey.fill(0);
      this.re = re;
      this.state.destroy();
      this.state = next;
      this.step = "read";
      return payload;
    } catch (error) {
      next?.destroy();
      this.fail();
      throw error;
    }
  }

  /** <- e, ee */
  writeMessage2(payload: Buffer = EMPTY): Buffer {
    if (this.step === "failed") {
      throw new NoiseError("the handshake failed");
    }
    if (this.step === "done") {
      throw new NoiseError("the handshake is already complete");
    }
    if (this.step !== "read" || !this.state) {
      throw new NoiseError("message 1 has not been read");
    }
    const data = asBuffer(payload, "payload");
    if (data.length > MAX_HANDSHAKE_PAYLOAD) {
      throw new NoiseError("handshake message too long");
    }
    const next = this.state.clone();
    try {
      next.mixHash(this.e.publicKey);
      mixDh(next, this.e.privateKey, this.re);
      const message = Buffer.concat([this.e.publicKey, next.encryptAndHash(data)]);
      checkSize(message);
      const [receiving, sending] = next.split();
      const handshakeHash = Buffer.from(next.h);
      this.e.privateKey.fill(0);
      this.re = EMPTY;
      this.state.destroy();
      next.destroy();
      this.state = null;
      this.session = new Session(sending, receiving, handshakeHash);
      this.step = "done";
      return message;
    } catch (error) {
      next.destroy();
      throw error;
    }
  }

  get complete(): Session {
    if (this.step === "failed") {
      throw new NoiseError("the handshake failed");
    }
    if (!this.session) {
      throw new NoiseError("the handshake is not finished");
    }
    return this.session;
  }
}
