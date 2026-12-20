# Security policy

## Supported versions

Only the latest release receives security fixes. This project is pre-1.0, so a fix ships as a new patch or minor release, not as a backport.

## Reporting a vulnerability

Report it privately through GitHub: open the repository's **Security** tab and choose **Report a vulnerability**. Please do not open a public issue or pull request for it.

Include the version, the steps to reproduce, and what an attacker gains. You can expect an acknowledgement within a few days. Once a fix is released, the advisory is published and you are credited unless you ask otherwise.

## Scope

This is a hand-written Noise handshake on `node:crypto` and has not been audited. Reports about the handshake and transport ciphers (a way to complete a handshake against an unpinned key, to forge, replay, reorder or truncate messages, or to recover keys or plaintext), nonce handling, the key id (collisions, ambiguity, comparison), and the packaging of the npm release are in scope. Features the library deliberately leaves out (other patterns, rekeying, pre-shared keys) are not vulnerabilities.
