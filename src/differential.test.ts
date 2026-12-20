import fs from "node:fs";
import { describe, expect, it } from "vitest";
import { keyPairFromPrivate, NkInitiator, NkResponder } from "./index.js";

// Transcripts made by the Python noiseprotocol package (scripts/gen-differential.py), an implementation
// independent of this one. Same keys in, so the bytes out must be identical.
interface Case {
  prologue: string;
  resp_static: string;
  resp_public: string;
  init_ephemeral: string;
  resp_ephemeral: string;
  payload1: string;
  payload2: string;
  msg1: string;
  msg2: string;
  handshake_hash: string;
  transport: { from: "initiator" | "responder"; plaintext: string; ciphertext: string }[];
}

const fixture = JSON.parse(fs.readFileSync(new URL("../test/differential.json", import.meta.url), "utf-8")) as {
  protocol: string;
  cases: Case[];
};
const hex = (value: string) => Buffer.from(value, "hex");

describe("differential test against the Python noiseprotocol package", () => {
  it("covers the suite this library implements, with a useful number of cases", () => {
    expect(fixture.protocol).toBe("Noise_NK_25519_ChaChaPoly_BLAKE2s");
    expect(fixture.cases.length).toBeGreaterThanOrEqual(50);
    expect(fixture.cases.some((c) => c.transport.length === 0)).toBe(true);
    expect(fixture.cases.some((c) => c.payload1 === "" && c.prologue === "")).toBe(true);
  });

  fixture.cases.forEach((c, index) => {
    it(`case ${index}: same bytes in both directions`, () => {
      const staticKey = keyPairFromPrivate(hex(c.resp_static));
      expect(staticKey.publicKey.toString("hex")).toBe(c.resp_public);

      const prologue = hex(c.prologue);
      const initiator = new NkInitiator({
        remoteStatic: staticKey.publicKey,
        prologue,
        ephemeral: keyPairFromPrivate(hex(c.init_ephemeral)),
      });
      const responder = new NkResponder({
        staticKey,
        prologue,
        ephemeral: keyPairFromPrivate(hex(c.resp_ephemeral)),
      });

      const msg1 = initiator.writeMessage1(hex(c.payload1));
      expect(msg1.toString("hex")).toBe(c.msg1);
      expect(responder.readMessage1(hex(c.msg1)).toString("hex")).toBe(c.payload1);

      const msg2 = responder.writeMessage2(hex(c.payload2));
      expect(msg2.toString("hex")).toBe(c.msg2);
      expect(initiator.readMessage2(hex(c.msg2)).toString("hex")).toBe(c.payload2);

      const client = initiator.complete;
      const hub = responder.complete;
      expect(client.handshakeHash.toString("hex")).toBe(c.handshake_hash);
      expect(hub.handshakeHash.toString("hex")).toBe(c.handshake_hash);

      for (const message of c.transport) {
        const [sender, receiver] = message.from === "initiator" ? [client, hub] : [hub, client];
        const sealed = sender.encrypt(hex(message.plaintext));
        expect(sealed.toString("hex")).toBe(message.ciphertext);
        expect(receiver.decrypt(hex(message.ciphertext)).toString("hex")).toBe(message.plaintext);
      }
    });
  });
});
