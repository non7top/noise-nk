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

/** Keys for the two directions once the handshake is done. Messages carry no associated data. */
export class Session {
  constructor(
    private readonly sending: CipherState,
    private readonly receiving: CipherState,
    /** Both sides compute the same value; comparing it out of band detects a splice. */
    readonly handshakeHash: Buffer,
  ) {}

  encrypt(plaintext: Buffer): Buffer {
    return this.sending.encrypt(EMPTY, plaintext);
  }

  decrypt(ciphertext: Buffer): Buffer {
    return this.receiving.decrypt(EMPTY, ciphertext);
  }
}

export interface InitiatorOptions {
  /** The hub's public key, already pinned by the user. */
  remoteStatic: Buffer;
  prologue?: Buffer;
  /** For test vectors only. */
  ephemeral?: KeyPair;
}

export interface ResponderOptions {
  staticKey: KeyPair;
  prologue?: Buffer;
  /** For test vectors only. */
  ephemeral?: KeyPair;
}

function start(prologue: Buffer | undefined, responderStatic: Buffer): SymmetricState {
  const state = new SymmetricState(PROTOCOL_NAME);
  state.mixHash(prologue ?? EMPTY);
  state.mixHash(responderStatic);
  return state;
}

const MAX_HANDSHAKE_PAYLOAD = MAX_MESSAGE - DHLEN - TAGLEN;

function checkSize(message: Buffer): void {
  if (message.length > MAX_MESSAGE) {
    throw new NoiseError("handshake message too long");
  }
}

function validateKeyPair(pair: KeyPair, role: string): KeyPair {
  if (pair.privateKey.length !== DHLEN || pair.publicKey.length !== DHLEN) {
    throw new NoiseError(`${role} key pair must be 32 bytes each`);
  }
  const derived = keyPairFromPrivate(pair.privateKey);
  if (!crypto.timingSafeEqual(derived.publicKey, pair.publicKey)) {
    throw new NoiseError(`${role} public key does not match private key`);
  }
  return derived;
}

/** The client side: anonymous, and it knows the hub's static key beforehand. */
export class NkInitiator {
  private state: SymmetricState;
  private readonly remoteStatic: Buffer;
  private readonly e: KeyPair;
  private step: "start" | "sent" | "done" = "start";
  private session: Session | null = null;

  constructor(options: InitiatorOptions) {
    if (options.remoteStatic.length !== DHLEN) {
      throw new NoiseError("the hub's public key is 32 bytes");
    }
    this.remoteStatic = Buffer.from(options.remoteStatic);
    this.state = start(options.prologue, this.remoteStatic);
    this.e = options.ephemeral ? validateKeyPair(options.ephemeral, "ephemeral") : generateKeyPair();
  }

  /** -> e, es */
  writeMessage1(payload: Buffer = EMPTY): Buffer {
    if (this.step !== "start") {
      throw new NoiseError("message 1 was already written");
    }
    if (payload.length > MAX_HANDSHAKE_PAYLOAD) {
      throw new NoiseError("handshake message too long");
    }
    const next = this.state.clone();
    next.mixHash(this.e.publicKey);
    next.mixKey(dh(this.e.privateKey, this.remoteStatic));
    const message = Buffer.concat([this.e.publicKey, next.encryptAndHash(payload)]);
    checkSize(message);
    this.state = next;
    this.step = "sent";
    return message;
  }

  /** <- e, ee; returns the hub's payload. */
  readMessage2(message: Buffer): Buffer {
    if (this.step !== "sent") {
      throw new NoiseError("message 1 has not been written");
    }
    checkSize(message);
    if (message.length < DHLEN) {
      throw new NoiseError("handshake message too short");
    }
    const next = this.state.clone();
    const re = message.subarray(0, DHLEN);
    next.mixHash(re);
    next.mixKey(dh(this.e.privateKey, re));
    const payload = next.decryptAndHash(message.subarray(DHLEN));
    const [sending, receiving] = next.split();
    this.state = next;
    this.session = new Session(sending, receiving, next.h);
    this.step = "done";
    return payload;
  }

  get complete(): Session {
    if (!this.session) {
      throw new NoiseError("the handshake is not finished");
    }
    return this.session;
  }
}

/** The hub side: it holds the static key, and learns nothing about the client. */
export class NkResponder {
  private state: SymmetricState;
  private readonly staticKey: KeyPair;
  private readonly e: KeyPair;
  private step: "start" | "read" | "done" = "start";
  private re: Buffer = EMPTY;
  private session: Session | null = null;

  constructor(options: ResponderOptions) {
    this.staticKey = validateKeyPair(options.staticKey, "static");
    this.state = start(options.prologue, this.staticKey.publicKey);
    this.e = options.ephemeral ? validateKeyPair(options.ephemeral, "ephemeral") : generateKeyPair();
  }

  /** -> e, es; returns the client's payload. Fails if the client was not talking to this key. */
  readMessage1(message: Buffer): Buffer {
    if (this.step !== "start") {
      throw new NoiseError("message 1 was already read");
    }
    checkSize(message);
    if (message.length < DHLEN) {
      throw new NoiseError("handshake message too short");
    }
    const next = this.state.clone();
    const re = Buffer.from(message.subarray(0, DHLEN));
    next.mixHash(re);
    next.mixKey(dh(this.staticKey.privateKey, re));
    const payload = next.decryptAndHash(message.subarray(DHLEN));
    this.re = re;
    this.state = next;
    this.step = "read";
    return payload;
  }

  /** <- e, ee */
  writeMessage2(payload: Buffer = EMPTY): Buffer {
    if (this.step !== "read") {
      throw new NoiseError("message 1 has not been read");
    }
    if (payload.length > MAX_HANDSHAKE_PAYLOAD) {
      throw new NoiseError("handshake message too long");
    }
    const next = this.state.clone();
    next.mixHash(this.e.publicKey);
    next.mixKey(dh(this.e.privateKey, this.re));
    const message = Buffer.concat([this.e.publicKey, next.encryptAndHash(payload)]);
    checkSize(message);
    const [receiving, sending] = next.split();
    this.state = next;
    this.session = new Session(sending, receiving, next.h);
    this.step = "done";
    return message;
  }

  get complete(): Session {
    if (!this.session) {
      throw new NoiseError("the handshake is not finished");
    }
    return this.session;
  }
}
