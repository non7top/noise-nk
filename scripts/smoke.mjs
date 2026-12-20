import assert from "node:assert/strict";
import { generateKeyPair, keyId, matchesKeyId, NkInitiator, NkResponder } from "noise-nk";

const server = generateKeyPair();
assert.ok(matchesKeyId(server.publicKey, keyId(server.publicKey)));

const client = new NkInitiator({ remoteStatic: server.publicKey });
const hub = new NkResponder({ staticKey: server });
hub.readMessage1(client.writeMessage1());
client.readMessage2(hub.writeMessage2());

const sealed = client.complete.encrypt(Buffer.from("hello"));
assert.equal(hub.complete.decrypt(sealed).toString(), "hello");
console.log("packed noise-nk works");
