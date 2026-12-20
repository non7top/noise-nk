import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import readline from "node:readline";
import { generateKeyPair, NkInitiator, NkResponder } from "../dist/index.js";

function startPeer() {
  const child = spawn("/usr/local/bin/noise-interop", [], { stdio: ["pipe", "pipe", "inherit"] });
  const lines = readline.createInterface({ input: child.stdout });
  const iter = lines[Symbol.asyncIterator]();

  return {
    async call(obj) {
      child.stdin.write(`${JSON.stringify(obj)}\n`);
      const next = await iter.next();
      if (next.done) {
        throw new Error("noise-interop exited unexpectedly");
      }
      return JSON.parse(next.value);
    },
    async close() {
      child.stdin.end();
      const [code] = await new Promise((resolve) => child.once("close", (...args) => resolve(args)));
      assert.equal(code, 0);
    },
  };
}

const sizes = [0, 1, 16, 32, 65, 255, 600];

for (let round = 0; round < 20; round++) {
  const prologue = round === 0 ? Buffer.alloc(0) : crypto.randomBytes(sizes[round % sizes.length]);
  const payload1 = round === 0 ? Buffer.alloc(0) : crypto.randomBytes(sizes[(round + 1) % sizes.length]);
  const payload2 = round === 0 ? Buffer.alloc(0) : crypto.randomBytes(sizes[(round + 2) % sizes.length]);
  const toGo = Array.from({ length: 4 }, (_, i) => crypto.randomBytes(sizes[(round + i) % sizes.length]));
  const fromGo = Array.from({ length: 4 }, (_, i) => crypto.randomBytes(sizes[(round + i + 3) % sizes.length]));

  // Direction A: noise-nk initiator <-> Go flynn/noise responder (fresh keys generated on both sides).
  {
    const peer = startPeer();
    const { pub } = await peer.call({ op: "responder" });
    const initiator = new NkInitiator({ remoteStatic: Buffer.from(pub, "hex"), prologue });
    const msg1 = initiator.writeMessage1(payload1);

    const r2 = await peer.call({
      prologue: prologue.toString("hex"),
      msg1: msg1.toString("hex"),
      payload2: payload2.toString("hex"),
    });
    assert.equal(r2.payload1, payload1.toString("hex"));
    const gotPayload2 = initiator.readMessage2(Buffer.from(r2.msg2, "hex"));
    assert.equal(gotPayload2.toString("hex"), payload2.toString("hex"));
    assert.equal(initiator.complete.handshakeHash.toString("hex"), r2.handshake_hash);

    const sealedToGo = toGo.map((pt) => initiator.complete.encrypt(pt).toString("hex"));
    const r3 = await peer.call({
      incoming: sealedToGo,
      messages: fromGo.map((pt) => pt.toString("hex")),
    });
    assert.deepEqual(
      r3.decrypted,
      toGo.map((pt) => pt.toString("hex")),
    );
    const openedFromGo = r3.encrypted.map((ct) => initiator.complete.decrypt(Buffer.from(ct, "hex")).toString("hex"));
    assert.deepEqual(
      openedFromGo,
      fromGo.map((pt) => pt.toString("hex")),
    );
    await peer.close();
  }

  // Direction B: Go flynn/noise initiator <-> noise-nk responder (fresh keys generated on both sides).
  {
    const peer = startPeer();
    const server = generateKeyPair();
    const responder = new NkResponder({ staticKey: server, prologue });

    const r1 = await peer.call({
      op: "initiator",
      prologue: prologue.toString("hex"),
      peer_pub: server.publicKey.toString("hex"),
      payload1: payload1.toString("hex"),
    });
    const gotPayload1 = responder.readMessage1(Buffer.from(r1.msg1, "hex"));
    assert.equal(gotPayload1.toString("hex"), payload1.toString("hex"));

    const msg2 = responder.writeMessage2(payload2);
    const r2 = await peer.call({
      msg2: msg2.toString("hex"),
      messages: fromGo.map((pt) => pt.toString("hex")),
    });
    assert.equal(r2.payload2, payload2.toString("hex"));
    assert.equal(responder.complete.handshakeHash.toString("hex"), r2.handshake_hash);

    for (let i = 0; i < fromGo.length; i++) {
      const opened = responder.complete.decrypt(Buffer.from(r2.encrypted[i], "hex"));
      assert.equal(opened.toString("hex"), fromGo[i].toString("hex"));
    }

    const sealedToGo = toGo.map((pt) => responder.complete.encrypt(pt).toString("hex"));
    const r3 = await peer.call({ incoming: sealedToGo });
    assert.deepEqual(
      r3.decrypted,
      toGo.map((pt) => pt.toString("hex")),
    );
    await peer.close();
  }
}

console.log("live Go flynn/noise interop passed (40 handshakes, 320 transport messages)");
