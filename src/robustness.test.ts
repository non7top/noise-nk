import { describe, expect, it } from "vitest";
import {
  generateKeyPair,
  keyId,
  matchesKeyId,
  type KeyPair,
  NkInitiator,
  NkResponder,
  NoiseError,
  normalizeKeyId,
} from "./index.js";

// Seeded, so a failure reproduces; the keys themselves are random per run.
function prng(seed: number) {
  let state = seed >>> 0;
  const next = () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = state;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  return {
    int: (below: number) => Math.floor(next() * below),
    bytes: (length: number) => Buffer.from(Array.from({ length }, () => Math.floor(next() * 256))),
  };
}

function flipBit(buffer: Buffer, bit: number): Buffer {
  const copy = Buffer.from(buffer);
  copy[bit >> 3] = (copy[bit >> 3] ?? 0) ^ (1 << (bit & 7));
  return copy;
}

function refused(action: () => unknown): boolean {
  try {
    action();
    return false;
  } catch (error) {
    return error instanceof NoiseError;
  }
}

const hub: KeyPair = generateKeyPair();
const fixedInitiator = generateKeyPair();
const fixedResponder = generateKeyPair();

const newInitiator = () => new NkInitiator({ remoteStatic: hub.publicKey, ephemeral: fixedInitiator });
const newResponder = () => new NkResponder({ staticKey: hub, ephemeral: fixedResponder });

const message1 = newInitiator().writeMessage1(Buffer.from("payload one"));
const message2 = (() => {
  const responder = newResponder();
  responder.readMessage1(message1);
  return responder.writeMessage2(Buffer.from("payload two"));
})();

function session() {
  const initiator = newInitiator();
  const responder = newResponder();
  responder.readMessage1(initiator.writeMessage1());
  initiator.readMessage2(responder.writeMessage2());
  return { client: initiator.complete, server: responder.complete };
}

describe("every single-bit change is refused with NoiseError", () => {
  it("in message 1", () => {
    for (let bit = 0; bit < message1.length * 8; bit++) {
      expect(refused(() => newResponder().readMessage1(flipBit(message1, bit)))).toBe(true);
    }
  });

  it("in message 2", () => {
    for (let bit = 0; bit < message2.length * 8; bit++) {
      const initiator = newInitiator();
      initiator.writeMessage1(Buffer.from("payload one"));
      expect(refused(() => initiator.readMessage2(flipBit(message2, bit)))).toBe(true);
    }
  });

  it("in a transport message, and the receiver still takes the real one afterwards", () => {
    const { client, server } = session();
    const sealed = client.encrypt(Buffer.from("the real message"));
    for (let bit = 0; bit < sealed.length * 8; bit++) {
      expect(refused(() => server.decrypt(flipBit(sealed, bit)))).toBe(true);
    }
    expect(server.decrypt(sealed)).toEqual(Buffer.from("the real message"));
  });
});

describe("a message of the wrong length is refused", () => {
  it("for every shorter prefix and for extra trailing bytes", () => {
    const { client, server } = session();
    const sealed = client.encrypt(Buffer.from("abcdef"));
    for (let length = 0; length < sealed.length; length++) {
      expect(refused(() => server.decrypt(sealed.subarray(0, length)))).toBe(true);
    }
    expect(refused(() => server.decrypt(Buffer.concat([sealed, Buffer.from([0])])))).toBe(true);
    expect(server.decrypt(sealed)).toEqual(Buffer.from("abcdef"));

    for (let length = 0; length < message1.length; length++) {
      expect(refused(() => newResponder().readMessage1(message1.subarray(0, length)))).toBe(true);
    }
    for (let length = 0; length < message2.length; length++) {
      const initiator = newInitiator();
      initiator.writeMessage1(Buffer.from("payload one"));
      expect(refused(() => initiator.readMessage2(message2.subarray(0, length)))).toBe(true);
    }
  });
});

describe("random garbage", () => {
  it("is refused by every entry point, and only ever with NoiseError", () => {
    const random = prng(1);
    for (let i = 0; i < 1500; i++) {
      const garbage = random.bytes(random.int(200));
      expect(refused(() => newResponder().readMessage1(garbage))).toBe(true);

      const initiator = newInitiator();
      initiator.writeMessage1();
      expect(refused(() => initiator.readMessage2(garbage))).toBe(true);

      const { server } = session();
      expect(refused(() => server.decrypt(garbage))).toBe(true);
    }
  }, 30_000);
});

describe("properties of random sessions", () => {
  it("round-trip payloads and traffic in both directions and agree on the handshake hash", () => {
    const random = prng(2);
    for (let i = 0; i < 100; i++) {
      const server = generateKeyPair();
      const prologue = random.bytes(random.int(40));
      const initiator = new NkInitiator({ remoteStatic: server.publicKey, prologue });
      const responder = new NkResponder({ staticKey: server, prologue });

      const first = random.bytes(random.int(300));
      const second = random.bytes(random.int(300));
      expect(responder.readMessage1(initiator.writeMessage1(first))).toEqual(first);
      expect(initiator.readMessage2(responder.writeMessage2(second))).toEqual(second);
      expect(initiator.complete.handshakeHash).toEqual(responder.complete.handshakeHash);

      for (let n = 0; n < 10; n++) {
        const plaintext = random.bytes(random.int(500));
        const [from, to] = random.int(2) === 0 ? [initiator, responder] : [responder, initiator];
        expect(to.complete.decrypt(from.complete.encrypt(plaintext))).toEqual(plaintext);
      }
    }
  });

  it("deliver only in order: any reordering is refused, and the in-order stream still works after", () => {
    const random = prng(3);
    for (let i = 0; i < 50; i++) {
      const { client, server } = session();
      const sealed = Array.from({ length: 6 }, (_, n) => client.encrypt(Buffer.from(`message ${n}`)));
      const swap = 1 + random.int(sealed.length - 1);
      expect(refused(() => server.decrypt(sealed[swap] ?? Buffer.alloc(0)))).toBe(true);
      sealed.forEach((message, n) => {
        expect(server.decrypt(message)).toEqual(Buffer.from(`message ${n}`));
      });
      expect(refused(() => server.decrypt(sealed[0] ?? Buffer.alloc(0)))).toBe(true);
    }
  });

  it("give every session fresh keys: the same plaintext seals differently each time", () => {
    const seen = new Set<string>();
    for (let i = 0; i < 50; i++) {
      const initiator = new NkInitiator({ remoteStatic: hub.publicKey });
      const responder = new NkResponder({ staticKey: hub });
      responder.readMessage1(initiator.writeMessage1());
      initiator.readMessage2(responder.writeMessage2());
      seen.add(initiator.complete.encrypt(Buffer.from("same plaintext")).toString("hex"));
    }
    expect(seen.size).toBe(50);
  });
});

describe("the key id", () => {
  it("is well-formed, matches its own key however typed, and differs between keys", () => {
    const ids = new Set<string>();
    for (let i = 0; i < 300; i++) {
      const key = generateKeyPair().publicKey;
      const id = keyId(key);
      expect(id).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
      expect(matchesKeyId(key, id)).toBe(true);
      expect(matchesKeyId(key, id.toLowerCase().replaceAll("-", ""))).toBe(true);
      expect(normalizeKeyId(id)).toBe(id);
      ids.add(id);
    }
    expect(ids.size).toBe(300);
  });

  it("rejects non-32-byte public keys", () => {
    expect(() => keyId(Buffer.alloc(0))).toThrow(NoiseError);
    expect(() => keyId(Buffer.alloc(31))).toThrow(NoiseError);
    expect(() => keyId(Buffer.alloc(44))).toThrow(NoiseError);
    expect(matchesKeyId(Buffer.alloc(0), "0000-0000-0000")).toBe(false);
    expect(matchesKeyId(Buffer.alloc(31), "0000-0000-0000")).toBe(false);
    expect(matchesKeyId(Buffer.alloc(44), "0000-0000-0000")).toBe(false);
  });

  it("does not match a key from text that only upper-cases to its id", () => {
    const key = Buffer.alloc(32);
    let counter = 0;
    while (!keyId(key).includes("SS")) {
      key.writeUInt32BE(++counter, 0);
    }
    const id = keyId(key);
    expect(matchesKeyId(key, id)).toBe(true);
    expect(matchesKeyId(key, id.replace("SS", String.fromCodePoint(0xdf)))).toBe(false);
  });

  it("rejects any single-character change", () => {
    const key = generateKeyPair().publicKey;
    const id = keyId(key);
    const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    for (let at = 0; at < id.length; at++) {
      if (id[at] === "-") {
        continue;
      }
      for (const replacement of alphabet) {
        if (replacement === id[at]) {
          continue;
        }
        const changed = id.slice(0, at) + replacement + id.slice(at + 1);
        expect(matchesKeyId(key, changed)).toBe(false);
      }
    }
  });
});

describe("arguments that are not bytes", () => {
  it("are refused with NoiseError before any state moves, while Uint8Array keeps working", () => {
    const { client, server } = session();
    const multibyte = String.fromCodePoint(0xe9).repeat(65519) as unknown as Buffer;
    expect(refused(() => client.encrypt(multibyte))).toBe(true);
    expect(refused(() => server.decrypt("a".repeat(32) as unknown as Buffer))).toBe(true);
    expect(server.decrypt(client.encrypt(Buffer.from("next")))).toEqual(Buffer.from("next"));

    const plain = new Uint8Array([1, 2, 3]);
    expect(server.decrypt(new Uint8Array(client.encrypt(plain)))).toEqual(Buffer.from(plain));
  });

  it("are refused by the key id functions without throwing a TypeError", () => {
    const text = "a".repeat(32) as unknown as Buffer;
    expect(refused(() => keyId(text))).toBe(true);
    expect(matchesKeyId(text, "2D74-V8EK-5EHE")).toBe(false);
    expect(matchesKeyId(hub.publicKey, 123 as unknown as string)).toBe(false);
    expect(normalizeKeyId(undefined as unknown as string)).toBeNull();
    expect(keyId(new Uint8Array(hub.publicKey) as Buffer)).toBe(keyId(hub.publicKey));
  });
});

describe("handshake state isolation and input validation", () => {
  it("fails closed when readMessage1 or readMessage2 fails, while caller errors stay recoverable", () => {
    const initiator = new NkInitiator({ remoteStatic: hub.publicKey });
    const responder = new NkResponder({ staticKey: hub });
    const realMsg1 = initiator.writeMessage1(Buffer.from("hello"));

    for (const bad of [
      flipBit(realMsg1, 0),
      flipBit(realMsg1, realMsg1.length * 8 - 1),
      realMsg1.subarray(0, 10),
      Buffer.alloc(65536),
      Buffer.concat([Buffer.alloc(32), Buffer.alloc(16)]),
    ]) {
      const r = new NkResponder({ staticKey: hub });
      expect(() => r.readMessage1(bad)).toThrow(NoiseError);
      expect((r as unknown as { e: KeyPair }).e.privateKey).toEqual(Buffer.alloc(32));
      expect((r as unknown as { state: unknown }).state).toBeNull();
      expect(() => r.readMessage1(realMsg1)).toThrow("the handshake failed");
      expect(() => r.writeMessage2()).toThrow("the handshake failed");
      expect(() => r.complete).toThrow("the handshake failed");
    }

    expect(responder.readMessage1(realMsg1)).toEqual(Buffer.from("hello"));
    const realMsg2 = responder.writeMessage2(Buffer.from("welcome"));

    for (const bad of [
      flipBit(realMsg2, 0),
      flipBit(realMsg2, realMsg2.length * 8 - 1),
      realMsg2.subarray(0, 10),
      Buffer.alloc(65536),
      Buffer.concat([Buffer.alloc(32), Buffer.alloc(16)]),
    ]) {
      const i = new NkInitiator({ remoteStatic: hub.publicKey });
      i.writeMessage1(Buffer.from("hello"));
      expect(() => i.readMessage2(bad)).toThrow(NoiseError);
      expect((i as unknown as { e: KeyPair }).e.privateKey).toEqual(Buffer.alloc(32));
      expect((i as unknown as { state: unknown }).state).toBeNull();
      expect(() => i.readMessage2(realMsg2)).toThrow("the handshake failed");
      expect(() => i.writeMessage1()).toThrow("the handshake failed");
      expect(() => i.complete).toThrow("the handshake failed");
    }

    // Wrong step order stays recoverable without killing the handshake.
    const orderedInit = new NkInitiator({ remoteStatic: hub.publicKey });
    const orderedResp = new NkResponder({ staticKey: hub });
    expect(() => orderedInit.readMessage2(realMsg2)).toThrow("message 1 has not been written");
    expect(() => orderedResp.writeMessage2()).toThrow("message 1 has not been read");
    expect(orderedResp.readMessage1(orderedInit.writeMessage1(Buffer.from("ok")))).toEqual(Buffer.from("ok"));
    expect(orderedInit.readMessage2(orderedResp.writeMessage2(Buffer.from("done")))).toEqual(Buffer.from("done"));
  });

  it("enforces the exact 65487-byte handshake payload limit without poisoning state", () => {
    const maxPayload = Buffer.alloc(65487, 0x41);
    const overPayload = Buffer.alloc(65488, 0x42);

    const initiator = new NkInitiator({ remoteStatic: hub.publicKey });
    const responder = new NkResponder({ staticKey: hub });
    expect(() => initiator.writeMessage1(overPayload)).toThrow(NoiseError);
    const msg1 = initiator.writeMessage1(maxPayload);
    expect(msg1).toHaveLength(65535);
    expect(responder.readMessage1(msg1)).toEqual(maxPayload);

    expect(() => responder.writeMessage2(overPayload)).toThrow(NoiseError);
    const msg2 = responder.writeMessage2(maxPayload);
    expect(msg2).toHaveLength(65535);
    expect(initiator.readMessage2(msg2)).toEqual(maxPayload);
  });

  it("deletes handshake secrets after split while keeping handshakeHash and staticKey intact, and Session.close zeroes transport keys", () => {
    const server = generateKeyPair();
    const expectedStaticPriv = Buffer.from(server.privateKey);
    const initiator = new NkInitiator({ remoteStatic: server.publicKey });
    const responder = new NkResponder({ staticKey: server });

    expect(responder.readMessage1(initiator.writeMessage1())).toEqual(Buffer.alloc(0));
    expect(initiator.readMessage2(responder.writeMessage2())).toEqual(Buffer.alloc(0));

    expect((initiator as unknown as { e: KeyPair }).e.privateKey).toEqual(Buffer.alloc(32));
    expect((responder as unknown as { e: KeyPair }).e.privateKey).toEqual(Buffer.alloc(32));
    expect((initiator as unknown as { state: unknown }).state).toBeNull();
    expect((responder as unknown as { state: unknown }).state).toBeNull();
    expect(server.privateKey).toEqual(expectedStaticPriv);

    const client = initiator.complete;
    const hubSession = responder.complete;
    expect(client.handshakeHash).toHaveLength(32);
    expect(client.handshakeHash).not.toEqual(Buffer.alloc(32));
    expect(client.handshakeHash).toEqual(hubSession.handshakeHash);

    const ct = client.encrypt(Buffer.from("still works"));
    expect(hubSession.decrypt(ct)).toEqual(Buffer.from("still works"));

    client.close();
    client.close();
    expect((client as unknown as { sending: { key: Buffer | null } }).sending.key).toBeNull();
    expect((client as unknown as { receiving: { key: Buffer | null } }).receiving.key).toBeNull();
    expect(() => client.encrypt(Buffer.from("after close"))).toThrow(NoiseError);
    expect(() => client.decrypt(ct)).toThrow(NoiseError);
  });

  it("validates responder staticKey and initiator/responder ephemeral pairs and copies caller buffers", () => {
    const other = generateKeyPair();
    expect(() => new NkResponder({ staticKey: { publicKey: Buffer.alloc(31), privateKey: hub.privateKey } })).toThrow(
      NoiseError,
    );
    expect(() => new NkResponder({ staticKey: { publicKey: hub.publicKey, privateKey: Buffer.alloc(31) } })).toThrow(
      NoiseError,
    );
    expect(() => new NkResponder({ staticKey: { publicKey: other.publicKey, privateKey: hub.privateKey } })).toThrow(
      NoiseError,
    );
    expect(
      () => new NkInitiator({ remoteStatic: hub.publicKey, ephemeral: { publicKey: other.publicKey, privateKey: hub.privateKey } }),
    ).toThrow(NoiseError);

    const remoteCopy = Buffer.from(hub.publicKey);
    const staticCopy = { publicKey: Buffer.from(hub.publicKey), privateKey: Buffer.from(hub.privateKey) };
    const initiator = new NkInitiator({ remoteStatic: remoteCopy });
    const responder = new NkResponder({ staticKey: staticCopy });
    remoteCopy.fill(0);
    staticCopy.publicKey.fill(0);
    staticCopy.privateKey.fill(0);

    const msg1 = initiator.writeMessage1(Buffer.from("still works"));
    expect(responder.readMessage1(msg1)).toEqual(Buffer.from("still works"));
    expect(initiator.readMessage2(responder.writeMessage2(Buffer.from("ok")))).toEqual(Buffer.from("ok"));
  });

  it("rejects cross-role messages and reflection, and handles empty transport and sliced Buffers", () => {
    const initiator = new NkInitiator({ remoteStatic: hub.publicKey });
    const responder = new NkResponder({ staticKey: hub });
    const msg1 = initiator.writeMessage1();
    const crossInit = new NkInitiator({ remoteStatic: hub.publicKey });
    crossInit.writeMessage1();
    expect(refused(() => crossInit.readMessage2(msg1))).toBe(true);
    expect(responder.readMessage1(msg1)).toEqual(Buffer.alloc(0));
    const msg2 = responder.writeMessage2();
    const crossResp = new NkResponder({ staticKey: hub });
    expect(refused(() => crossResp.readMessage1(msg2))).toBe(true);
    expect(initiator.readMessage2(msg2)).toEqual(Buffer.alloc(0));

    const client = initiator.complete;
    const server = responder.complete;
    const emptySealed = client.encrypt(Buffer.alloc(0));
    expect(emptySealed).toHaveLength(16);
    expect(refused(() => client.decrypt(emptySealed))).toBe(true);
    expect(refused(() => server.decrypt(emptySealed.subarray(0, 15)))).toBe(true);
    expect(refused(() => server.decrypt(flipBit(emptySealed, 0)))).toBe(true);
    expect(server.decrypt(emptySealed)).toEqual(Buffer.alloc(0));

    // Sliced Buffers with non-zero byteOffset across all entry points.
    const arena = Buffer.alloc(128, 0xaa);
    hub.publicKey.copy(arena, 10);
    const prologue = Buffer.from("xxprologxx").subarray(2, 8);
    const slicedInit = new NkInitiator({ remoteStatic: arena.subarray(10, 42), prologue });
    const slicedResp = new NkResponder({ staticKey: hub, prologue });
    const m1 = slicedInit.writeMessage1(Buffer.from("12hello34").subarray(2, 7));
    const paddedM1 = Buffer.concat([Buffer.from([1, 2, 3]), m1, Buffer.from([4, 5])]).subarray(3, 3 + m1.length);
    expect(slicedResp.readMessage1(paddedM1)).toEqual(Buffer.from("hello"));
    const m2 = slicedResp.writeMessage2();
    expect(slicedInit.readMessage2(m2)).toEqual(Buffer.alloc(0));
    const sealed = slicedInit.complete.encrypt(Buffer.from("abmsgcd").subarray(2, 5));
    const paddedSealed = Buffer.concat([Buffer.from([9]), sealed, Buffer.from([8])]).subarray(1, 1 + sealed.length);
    expect(slicedResp.complete.decrypt(paddedSealed)).toEqual(Buffer.from("msg"));
  });

  it("fails closed in writeMessage1 when remoteStatic is unusable", () => {
    for (const badStatic of [Buffer.alloc(32), Buffer.from(`01${"00".repeat(31)}`, "hex")]) {
      const initiator = new NkInitiator({ remoteStatic: badStatic });
      expect(() => initiator.writeMessage1()).toThrow(NoiseError);
      expect((initiator as unknown as { e: KeyPair }).e.privateKey).toEqual(Buffer.alloc(32));
      expect((initiator as unknown as { state: unknown }).state).toBeNull();
      expect(() => initiator.writeMessage1()).toThrow("the handshake failed");
      expect(() => initiator.readMessage2(message2)).toThrow("the handshake failed");
      expect(() => initiator.complete).toThrow("the handshake failed");
    }
  });

  it("reports handshake message too short for 32-to-47-byte messages and already-complete errors after done", () => {
    const validPub = generateKeyPair().publicKey;
    for (const shortMsg of [validPub, Buffer.concat([validPub, Buffer.alloc(15)])]) {
      const r = new NkResponder({ staticKey: hub });
      expect(() => r.readMessage1(shortMsg)).toThrow("handshake message too short");
      expect(() => r.writeMessage2()).toThrow("the handshake failed");

      const i = new NkInitiator({ remoteStatic: hub.publicKey });
      i.writeMessage1();
      expect(() => i.readMessage2(shortMsg)).toThrow("handshake message too short");
      expect(() => i.complete).toThrow("the handshake failed");
    }

    const i = new NkInitiator({ remoteStatic: hub.publicKey });
    const r = new NkResponder({ staticKey: hub });
    r.readMessage1(i.writeMessage1());
    const m2 = r.writeMessage2();
    i.readMessage2(m2);
    expect(() => i.readMessage2(m2)).toThrow("the handshake is already complete");
    expect(() => r.writeMessage2()).toThrow("the handshake is already complete");
    expect(r.complete.decrypt(i.complete.encrypt(Buffer.from("ok")))).toEqual(Buffer.from("ok"));
  });

  it("zeroes the responder's internal staticKey copy after readMessage1 succeeds or fails", () => {
    const server = generateKeyPair();
    const expectedStaticPriv = Buffer.from(server.privateKey);
    const initiator = new NkInitiator({ remoteStatic: server.publicKey });
    const msg1 = initiator.writeMessage1(Buffer.from("hi"));

    const okResp = new NkResponder({ staticKey: server });
    expect(okResp.readMessage1(msg1)).toEqual(Buffer.from("hi"));
    expect((okResp as unknown as { staticKey: KeyPair }).staticKey.privateKey).toEqual(Buffer.alloc(32));
    expect(server.privateKey).toEqual(expectedStaticPriv);
    expect(initiator.readMessage2(okResp.writeMessage2(Buffer.from("yo")))).toEqual(Buffer.from("yo"));

    const badResp = new NkResponder({ staticKey: server });
    expect(() => badResp.readMessage1(flipBit(msg1, 0))).toThrow(NoiseError);
    expect((badResp as unknown as { staticKey: KeyPair }).staticKey.privateKey).toEqual(Buffer.alloc(32));
    expect(server.privateKey).toEqual(expectedStaticPriv);
  });

  it("rejects non-Uint8Array runtime inputs with NoiseError without poisoning state, and accepts plain Uint8Array", () => {
    const str32 = "\u00e9".repeat(32);
    const str48 = "a".repeat(48);
    expect(() => new NkInitiator(null as unknown as { remoteStatic: Buffer })).toThrow(NoiseError);
    expect(() => new NkInitiator({ remoteStatic: str32 as unknown as Buffer })).toThrow(NoiseError);
    expect(() => new NkInitiator({ remoteStatic: hub.publicKey, prologue: "hi" as unknown as Buffer })).toThrow(NoiseError);
    expect(() => new NkInitiator({ remoteStatic: hub.publicKey, ephemeral: null as unknown as KeyPair })).toThrow(NoiseError);
    expect(() => new NkResponder(null as unknown as { staticKey: KeyPair })).toThrow(NoiseError);
    expect(() => new NkResponder({ staticKey: null as unknown as KeyPair })).toThrow(NoiseError);
    expect(() => new NkResponder({ staticKey: { publicKey: str32 as unknown as Buffer, privateKey: hub.privateKey } })).toThrow(
      NoiseError,
    );
    expect(() => new NkResponder({ staticKey: hub, prologue: "hi" as unknown as Buffer })).toThrow(NoiseError);
    expect(() => new NkResponder({ staticKey: hub, ephemeral: null as unknown as KeyPair })).toThrow(NoiseError);

    const initiator = new NkInitiator({ remoteStatic: hub.publicKey });
    const responder = new NkResponder({ staticKey: hub });
    expect(() => initiator.writeMessage1("hi" as unknown as Buffer)).toThrow(NoiseError);
    const m1 = initiator.writeMessage1(Buffer.from("ok"));
    expect(() => responder.readMessage1(str48 as unknown as Buffer)).toThrow(NoiseError);
    expect(responder.readMessage1(m1)).toEqual(Buffer.from("ok"));
    expect(() => responder.writeMessage2("hi" as unknown as Buffer)).toThrow(NoiseError);
    const m2 = responder.writeMessage2(Buffer.from("done"));
    expect(() => initiator.readMessage2(str48 as unknown as Buffer)).toThrow(NoiseError);
    expect(initiator.readMessage2(m2)).toEqual(Buffer.from("done"));

    const client = initiator.complete;
    const server = responder.complete;
    expect(() => client.encrypt("\u00e9".repeat(65519) as unknown as Buffer)).toThrow(NoiseError);
    expect(() => server.decrypt(str48 as unknown as Buffer)).toThrow(NoiseError);
    expect(server.decrypt(client.encrypt(Buffer.from("in sync")))).toEqual(Buffer.from("in sync"));

    // Plain (non-Buffer) Uint8Array views including non-zero byteOffset work across nk entry points.
    const raw = new Uint8Array(96);
    raw.set(hub.publicKey, 8);
    const u8Static = raw.subarray(8, 40);
    const u8Prologue = new Uint8Array([1, 2, 3, 4]).subarray(1, 3);
    const u8Init = new NkInitiator({ remoteStatic: u8Static as Buffer, prologue: u8Prologue as Buffer });
    const u8Resp = new NkResponder({
      staticKey: {
        publicKey: new Uint8Array(hub.publicKey) as Buffer,
        privateKey: new Uint8Array(hub.privateKey) as Buffer,
      },
      prologue: u8Prologue as Buffer,
    });
    const u8M1 = u8Init.writeMessage1(new Uint8Array([10, 20]) as Buffer);
    expect(u8Resp.readMessage1(new Uint8Array(u8M1) as Buffer)).toEqual(Buffer.from([10, 20]));
    const u8M2 = u8Resp.writeMessage2(new Uint8Array([30, 40]) as Buffer);
    expect(u8Init.readMessage2(new Uint8Array(u8M2) as Buffer)).toEqual(Buffer.from([30, 40]));
    const u8Sealed = u8Init.complete.encrypt(new Uint8Array([50, 60]) as Buffer);
    expect(u8Resp.complete.decrypt(new Uint8Array(u8Sealed) as Buffer)).toEqual(Buffer.from([50, 60]));
  });
});
