# noise-nk

The Noise NK handshake, `Noise_NK_25519_ChaChaPoly_BLAKE2s`, on `node:crypto` only: no dependencies, no native modules. Node 22.13 or newer. Written in TypeScript, ships ES modules and type declarations.

NK fits a client that has no identity of its own and talks to a server whose public key it already knows: the client is anonymous, the server is authenticated by the key the client pinned, and every session gets fresh keys (forward secrecy).

It also holds the key id: 60 bits of the BLAKE2s hash of the server's public key as `XXXX-XXXX-XXXX`, short enough to read aloud and type, so a user can pin a server by typing the id the server printed.

Status: early, and not audited. See "Not included" below.

## Install

```
npm install noise-nk
```

## Use

```ts
import { generateKeyPair, keyId, matchesKeyId, NkInitiator, NkResponder } from "noise-nk";

// Server, once: make a key pair, store the private key, show the id.
const server = generateKeyPair();
console.log(keyId(server.publicKey)); // for example 7GQ2-K9XD-M4TA

// Client, once: the user types the id; check it against the key the server sent.
if (!matchesKeyId(serverPublicKey, typedId)) {
  throw new Error("this is not the server you meant");
}

// Every connection:
const client = new NkInitiator({ remoteStatic: serverPublicKey });
const hub = new NkResponder({ staticKey: server });
hub.readMessage1(client.writeMessage1()); // -> e, es
client.readMessage2(hub.writeMessage2()); // <- e, ee

const sealed = client.complete.encrypt(Buffer.from("hello"));
hub.complete.decrypt(sealed); // Buffer "hello"
```

The two handshake messages and every sealed message are plain buffers. Moving them (a socket, a pipe, a WebSocket frame) and framing them is up to the caller; each message must stay under 65535 bytes.

`keyPairFromPrivate(privateKey)` rebuilds a key pair from a stored 32-byte private key. `normalizeKeyId(text)` accepts any case, spaces, a missing dash, and reads `O` as `0` and `I` or `L` as `1`.

## What it checks

- Message 1 only decrypts for a server that holds the key the client pinned; any other server fails with `NoiseError`.
- Altered, replayed, reordered, truncated and oversize messages are refused, and a failed decrypt does not advance the counter.
- A low-order or malformed peer public key is refused.
- `prologue` is mixed into the handshake on both sides; use it to bind the session to something both ends know (a protocol name and version, for example). A mismatch fails the handshake.
- `session.handshakeHash` is the same on both sides and can be compared out of band.

The test suite reproduces the published cacophony test vector for this protocol name (fixed ephemeral keys, byte for byte, both roles). The `ephemeral` option exists for that test and must not be set in production.

## Not included

Only this one pattern and cipher suite. No rekeying, no pre-shared keys, no other patterns, no stream or socket wrapper. Secret keys live in ordinary `Buffer`s and are not zeroed. The code has not been audited.

## Verify a release

Releases are published from GitHub Actions with npm provenance and a build attestation:

```
npm audit signatures
gh attestation verify noise-nk-<version>.tgz --repo non7top/noise-nk
```

The tarball, `SHA256SUMS` and a cosign bundle per file are attached to each GitHub release.

## Development

Everything runs in containers; nothing needs Node or npm on the host. `make check` runs lint, type check and tests; `make help` lists the rest.

## License

MIT
