import {
  type CipherState,
  DHLEN,
  dh,
  generateKeyPair,
  type KeyPair,
  MAX_MESSAGE,
  NoiseError,
  SymmetricState,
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

function checkSize(message: Buffer): void {
  if (message.length > MAX_MESSAGE) {
    throw new NoiseError("handshake message too long");
  }
}

/** The client side: anonymous, and it knows the hub's static key beforehand. */
export class NkInitiator {
  private readonly state: SymmetricState;
  private readonly e: KeyPair;
  private step: "start" | "sent" | "done" = "start";
  private session: Session | null = null;

  constructor(private readonly options: InitiatorOptions) {
    if (options.remoteStatic.length !== DHLEN) {
      throw new NoiseError("the hub's public key is 32 bytes");
    }
    this.state = start(options.prologue, options.remoteStatic);
    this.e = options.ephemeral ?? generateKeyPair();
  }

  /** -> e, es */
  writeMessage1(payload: Buffer = EMPTY): Buffer {
    if (this.step !== "start") {
      throw new NoiseError("message 1 was already written");
    }
    this.state.mixHash(this.e.publicKey);
    this.state.mixKey(dh(this.e.privateKey, this.options.remoteStatic));
    const message = Buffer.concat([this.e.publicKey, this.state.encryptAndHash(payload)]);
    checkSize(message);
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
    const re = message.subarray(0, DHLEN);
    this.state.mixHash(re);
    this.state.mixKey(dh(this.e.privateKey, re));
    const payload = this.state.decryptAndHash(message.subarray(DHLEN));
    const [sending, receiving] = this.state.split();
    this.session = new Session(sending, receiving, this.state.h);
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
  private readonly state: SymmetricState;
  private readonly e: KeyPair;
  private step: "start" | "read" | "done" = "start";
  private re: Buffer = EMPTY;
  private session: Session | null = null;

  constructor(private readonly options: ResponderOptions) {
    this.state = start(options.prologue, options.staticKey.publicKey);
    this.e = options.ephemeral ?? generateKeyPair();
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
    this.re = Buffer.from(message.subarray(0, DHLEN));
    this.state.mixHash(this.re);
    this.state.mixKey(dh(this.options.staticKey.privateKey, this.re));
    const payload = this.state.decryptAndHash(message.subarray(DHLEN));
    this.step = "read";
    return payload;
  }

  /** <- e, ee */
  writeMessage2(payload: Buffer = EMPTY): Buffer {
    if (this.step !== "read") {
      throw new NoiseError("message 1 has not been read");
    }
    this.state.mixHash(this.e.publicKey);
    this.state.mixKey(dh(this.e.privateKey, this.re));
    const message = Buffer.concat([this.e.publicKey, this.state.encryptAndHash(payload)]);
    checkSize(message);
    const [receiving, sending] = this.state.split();
    this.session = new Session(sending, receiving, this.state.h);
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
