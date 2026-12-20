import fs from "node:fs";
import { describe, expect, it } from "vitest";
import { generateKeyPair, keyPairFromPrivate, NkInitiator, NkResponder, NoiseError } from "./index.js";

// Test vector for Noise_NK_25519_ChaChaPoly_BLAKE2s from the public cacophony suite (fixed ephemeral keys).
const vector = JSON.parse(fs.readFileSync(new URL("../test/vector.json", import.meta.url), "utf-8")) as {
  init_prologue: string;
  init_ephemeral: string;
  init_remote_static: string;
  resp_static: string;
  resp_ephemeral: string;
  handshake_hash: string;
  messages: { payload: string; ciphertext: string }[];
};
const hex = (value: string) => Buffer.from(value, "hex");
const text = (value: string) => Buffer.from(value);

function pair(prologue = Buffer.alloc(0)) {
  const hub = generateKeyPair();
  const initiator = new NkInitiator({ remoteStatic: hub.publicKey, prologue });
  const responder = new NkResponder({ staticKey: hub, prologue });
  return { hub, initiator, responder };
}

function handshake(initiator: NkInitiator, responder: NkResponder) {
  responder.readMessage1(initiator.writeMessage1());
  initiator.readMessage2(responder.writeMessage2());
  return { client: initiator.complete, hub: responder.complete };
}

describe("the published test vector", () => {
  const responderStatic = keyPairFromPrivate(hex(vector.resp_static));

  it("derives the public key the initiator was given", () => {
    expect(responderStatic.publicKey.toString("hex")).toBe(vector.init_remote_static);
  });

  it("reproduces every handshake and transport message on both sides", () => {
    const prologue = hex(vector.init_prologue);
    const initiator = new NkInitiator({
      remoteStatic: hex(vector.init_remote_static),
      prologue,
      ephemeral: keyPairFromPrivate(hex(vector.init_ephemeral)),
    });
    const responder = new NkResponder({
      staticKey: responderStatic,
      prologue,
      ephemeral: keyPairFromPrivate(hex(vector.resp_ephemeral)),
    });
    const [m1, m2, ...transport] = vector.messages;

    const first = initiator.writeMessage1(hex(m1?.payload ?? ""));
    expect(first.toString("hex")).toBe(m1?.ciphertext);
    expect(responder.readMessage1(first).toString("hex")).toBe(m1?.payload);

    const second = responder.writeMessage2(hex(m2?.payload ?? ""));
    expect(second.toString("hex")).toBe(m2?.ciphertext);
    expect(initiator.readMessage2(second).toString("hex")).toBe(m2?.payload);

    expect(initiator.complete.handshakeHash.toString("hex")).toBe(vector.handshake_hash);
    expect(responder.complete.handshakeHash.toString("hex")).toBe(vector.handshake_hash);

    transport.forEach((message, index) => {
      const fromInitiator = index % 2 === 0;
      const [sender, receiver] = fromInitiator
        ? [initiator.complete, responder.complete]
        : [responder.complete, initiator.complete];
      const sealed = sender.encrypt(hex(message.payload));
      expect(sealed.toString("hex")).toBe(message.ciphertext);
      expect(receiver.decrypt(sealed).toString("hex")).toBe(message.payload);
    });
  });
});

describe("a handshake with random keys", () => {
  it("carries payloads and traffic both ways", () => {
    const { initiator, responder } = pair();
    expect(responder.readMessage1(initiator.writeMessage1(text("hello")))).toEqual(text("hello"));
    expect(initiator.readMessage2(responder.writeMessage2(text("welcome")))).toEqual(text("welcome"));
    const client = initiator.complete;
    const hub = responder.complete;
    expect(hub.decrypt(client.encrypt(text("ping")))).toEqual(text("ping"));
    expect(client.decrypt(hub.encrypt(text("pong")))).toEqual(text("pong"));
    expect(client.handshakeHash).toEqual(hub.handshakeHash);
  });

  it("gives every session fresh keys", () => {
    const first = pair();
    const second = pair();
    const a = handshake(first.initiator, first.responder);
    const b = handshake(second.initiator, second.responder);
    expect(a.client.handshakeHash).not.toEqual(b.client.handshakeHash);
  });
});

describe("what an attacker cannot do", () => {
  it("cannot complete a handshake as a hub whose key the client did not pin", () => {
    const pinned = generateKeyPair();
    const impostor = generateKeyPair();
    const initiator = new NkInitiator({ remoteStatic: pinned.publicKey });
    const responder = new NkResponder({ staticKey: impostor });
    expect(() => responder.readMessage1(initiator.writeMessage1(text("secret")))).toThrow(NoiseError);
  });

  it("is refused when the prologues differ", () => {
    const hub = generateKeyPair();
    const initiator = new NkInitiator({ remoteStatic: hub.publicKey, prologue: text("a") });
    const responder = new NkResponder({ staticKey: hub, prologue: text("b") });
    expect(() => responder.readMessage1(initiator.writeMessage1(text("x")))).toThrow(NoiseError);
  });

  it("is refused when the hub's reply is altered", () => {
    const { initiator, responder } = pair();
    responder.readMessage1(initiator.writeMessage1());
    const reply = responder.writeMessage2(text("hi"));
    reply[reply.length - 1] = (reply.at(-1) ?? 0) ^ 1;
    expect(() => initiator.readMessage2(reply)).toThrow(NoiseError);
  });

  it("is refused when the hub's ephemeral key is replaced", () => {
    const { initiator, responder } = pair();
    responder.readMessage1(initiator.writeMessage1());
    const reply = responder.writeMessage2(text("hi"));
    generateKeyPair().publicKey.copy(reply, 0);
    expect(() => initiator.readMessage2(reply)).toThrow(NoiseError);
  });

  it("cannot alter, replay or reorder traffic", () => {
    const { client, hub } = handshake(...(Object.values(pair()).slice(1) as [NkInitiator, NkResponder]));
    const one = client.encrypt(text("one"));
    const two = client.encrypt(text("two"));

    const flipped = Buffer.from(one);
    flipped[0] = (flipped[0] ?? 0) ^ 1;
    expect(() => hub.decrypt(flipped)).toThrow(NoiseError);
    expect(() => hub.decrypt(two)).toThrow(NoiseError);
    expect(hub.decrypt(one)).toEqual(text("one"));
    expect(() => hub.decrypt(one)).toThrow(NoiseError);
    expect(hub.decrypt(two)).toEqual(text("two"));
  });

  it("rejects a low-order public key from the peer", () => {
    const hub = generateKeyPair();
    const responder = new NkResponder({ staticKey: hub });
    const message = Buffer.concat([Buffer.alloc(32), Buffer.alloc(16)]);
    expect(() => responder.readMessage1(message)).toThrow(NoiseError);
  });
});

describe("misuse", () => {
  it("enforces the message order", () => {
    const { initiator, responder } = pair();
    expect(() => initiator.readMessage2(Buffer.alloc(48))).toThrow("message 1 has not been written");
    expect(() => responder.writeMessage2()).toThrow("message 1 has not been read");
    expect(() => initiator.complete).toThrow("not finished");
    const first = initiator.writeMessage1();
    expect(() => initiator.writeMessage1()).toThrow("already written");
    responder.readMessage1(first);
    expect(() => responder.readMessage1(first)).toThrow("already read");
  });

  it("rejects short messages and a wrong-sized key", () => {
    const { responder } = pair();
    expect(() => responder.readMessage1(Buffer.alloc(10))).toThrow("too short");
    expect(() => new NkInitiator({ remoteStatic: Buffer.alloc(31) })).toThrow("32 bytes");
  });

  it("refuses a message over the 65535 byte limit", () => {
    const { initiator, responder } = pair();
    expect(() => initiator.writeMessage1(Buffer.alloc(70000))).toThrow("too long");
    const { client } = handshake(...(Object.values(pair()).slice(1) as [NkInitiator, NkResponder]));
    expect(() => client.encrypt(Buffer.alloc(65520))).toThrow("too long");
    expect(client.encrypt(Buffer.alloc(65519))).toHaveLength(65535);
    expect(responder).toBeDefined();
  });
});
