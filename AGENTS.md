# noise-nk

The Noise NK handshake (`Noise_NK_25519_ChaChaPoly_BLAKE2s`) on `node:crypto`, with no dependencies, plus a typeable key id. Published to npm as `noise-nk`. The README is for users; process for contributors and agents lives here.

## Rules for the code

- No runtime dependencies and no native modules: only `node:crypto`. Adding one needs a reason that beats that.
- Any change to the handshake or the ciphers must keep the cacophony test vector in `test/vector.json` passing. A reference value for a new test comes from a separate implementation (Python `hashlib` was used for the key id), never from the code under test.
- A new failure path gets a case in `src/robustness.test.ts`. Before trusting a new test, break the code on purpose and check the test fails.
- A failed decrypt must not advance the nonce. A peer-controlled failure throws `NoiseError`, never a raw OpenSSL error.
- Comments are rare: why, not what, one line.

## Layout

| What | Where |
|---|---|
| Hash, HMAC/HKDF, ChaChaPoly cipher state, symmetric state, X25519 | `src/primitives.ts` |
| The NK initiator, responder and session | `src/nk.ts` |
| The key id and its normalisation | `src/keyId.ts` |
| Published test vector | `test/vector.json` |
| Seeded transcripts made by the Python `noiseprotocol` package (generated, do not edit by hand) | `test/differential.json`, `scripts/gen-differential.py` |
| Differential replay; bit-flip, truncation, garbage and reordering tests | `src/differential.test.ts`, `src/robustness.test.ts` |

`dist/` is generated and git-ignored. After changing `scripts/gen-differential.py`, run `make fixtures` and commit the result; CI regenerates the file and fails on any difference.

## Build, test, lint

Everything runs in a throwaway non-root container; nothing needs Node or npm on the host. Docker objects carry `local.repo`, `local.purpose` and `local.lifecycle` labels.

```
make image      # build the dev image
make install    # npm ci into the node_modules volume
make lock       # npm install, after changing package.json
make lint       # biome
make typecheck  # tsc --noEmit
make test       # vitest
make check      # all three
make build      # tsc to dist/
make smoke      # install the packed tarball in an empty project and run a handshake
make fixtures   # regenerate test/differential.json in a Python container
```

Pass `RUN_FLAGS=-T` when there is no terminal.

## Commits, PRs, CI

- Conventional Commits; the scope names the area (`fix(keyid):`), never the product. Dependabot uses `deps`.
- Merge commits only, and a PR is required on `master`. release-please reads every commit that lands, so each one must conform; CI checks the PR title and every commit.
- Workflows in `.github/workflows`: `build` (lint, typecheck, test), `pre-commit`, `lint` (shared actionlint), `conventional-commits`, `release-please`, `release-please-preview`, `release` (npm publish).
- Repo settings are declarative in `.github/repo-config.json`; `gh repo-config push --dry-run` printing "No changes" is the drift check.
- Test a workflow with `act` on a throwaway copy of the repo, never with `--bind` on the working tree: the checkout step can delete the tree.

## Releasing

release-please opens a release PR from the commits; merging it tags `vX.Y.Z` and updates `package.json` and the manifest (do not edit those by hand). The `release` workflow then runs the checks, packs the tarball, attests and signs it, publishes to npm with provenance through npm trusted publishing (no token secret), and uploads the tarball, `SHA256SUMS` and cosign bundles to the GitHub release. A failed run is repaired with `workflow_dispatch` and the tag.

One-time setup, by the package owner. npm only takes a trusted publisher for a package that already exists (`npm trust` documents "Package must exist"), so the first version is published by hand from a checkout of the release tag, with 2FA and without provenance (`npm publish --access public --provenance=false`; `publishConfig` asks for provenance, which npm only produces in CI). Then add the trusted publisher with npm 11.15.0 or newer:

```
npm trust github noise-nk --file release.yml --repo non7top/noise-nk --env npm --allow-publish
```

`--allow-publish` is required: without it the entry only allows `npm stage publish`, not the `npm publish` this workflow runs. A new entry expires if it does not complete a publish within 2 days. Re-run the release for the hand-published tag with `gh workflow run release.yml -f tag=vX.Y.Z`: the publish step sees the version on npm and skips it, and the assets are uploaded. From the next release on, no npm token is needed.
