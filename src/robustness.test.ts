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
  });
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
