# Changelog

## [0.2.2](https://github.com/non7top/noise-nk/compare/v0.2.1...v0.2.2) (2027-01-02)


### Dependencies

* bump @biomejs/biome ([98ffc24](https://github.com/non7top/noise-nk/commit/98ffc240dd208b93cdea9caff7c8f8b29d3f9f9b))
* bump golang from 1.25-bookworm to 1.27-bookworm ([b9a8deb](https://github.com/non7top/noise-nk/commit/b9a8deb06f84e971b6a258fb08f8144e6be3de3f))
* bump python from 3.13-slim to 3.15-slim ([8fce2a4](https://github.com/non7top/noise-nk/commit/8fce2a448d0d068f9d269027c68ea571cf5bdb9c))

## [0.2.1](https://github.com/non7top/noise-nk/compare/v0.2.0...v0.2.1) (2026-12-20)


### Bug Fixes

* **keyid:** reject non-ASCII characters before upper-casing ([7276512](https://github.com/non7top/noise-nk/commit/7276512f1db6ec253c6c6246b0b3744969dee4a2))
* **keyid:** reject non-ASCII characters before upper-casing ([f33fc43](https://github.com/non7top/noise-nk/commit/f33fc43277074510ce38fac0a8bc17ea7417cd5e))
* **nk:** check 48-byte handshake minimum and report already-complete state ([f2d5bc6](https://github.com/non7top/noise-nk/commit/f2d5bc6379316e53b84fc4b7072857e6bd8f775e))
* **nk:** check 48-byte handshake minimum and report already-complete state ([6040700](https://github.com/non7top/noise-nk/commit/6040700a4938d24051ae89ebcf4f00a7289d8253))
* **nk:** fail closed in writeMessage1 when DH fails ([d640bab](https://github.com/non7top/noise-nk/commit/d640bab1ea486fee22c3a3b975463cf4b966eb39))
* **nk:** fail closed in writeMessage1 when DH fails ([aa27597](https://github.com/non7top/noise-nk/commit/aa27597bc4775710da487dad8a43b55023a7752e))
* **nk:** validate Uint8Array runtime inputs before changing state ([56d86ce](https://github.com/non7top/noise-nk/commit/56d86ce20683e31c25be774e75ee153cddcd58d8))
* **nk:** validate Uint8Array runtime inputs before changing state ([8132da9](https://github.com/non7top/noise-nk/commit/8132da9a026dd00afc8ca5dca6f6d2821fd70284))
* **nk:** zero responder static key copy and DH shared secrets ([8f8c54e](https://github.com/non7top/noise-nk/commit/8f8c54e24f8567dca32741b0c0185822df5b7326))
* **nk:** zero responder static key copy and DH shared secrets ([053e8e4](https://github.com/non7top/noise-nk/commit/053e8e448cb8888b04c281752803fdf9ca31b69c))
* **primitives:** refuse non-byte arguments with NoiseError ([fa91805](https://github.com/non7top/noise-nk/commit/fa918055681049ee8e2b7ca016bf15c6cc690cab))
* **primitives:** refuse non-byte arguments with NoiseError ([6fbe422](https://github.com/non7top/noise-nk/commit/6fbe422de9bbae7bf808e25cb4426eeb63720198))
* **primitives:** refuse SymmetricState use after destroy ([435a6ec](https://github.com/non7top/noise-nk/commit/435a6ec1f0a00d07e669bdd7b148e8584c018ee8))
* **primitives:** refuse SymmetricState use after destroy ([2244ec4](https://github.com/non7top/noise-nk/commit/2244ec4214d70424afe8d8c0d4766ff94fd9a9f0))
* **primitives:** set NoiseError name so error.name is NoiseError ([3f01eb2](https://github.com/non7top/noise-nk/commit/3f01eb2fb01a128c530fccf862b32ad7b086c605))
* **primitives:** set NoiseError name so error.name is NoiseError ([958075d](https://github.com/non7top/noise-nk/commit/958075dd7b2566d5d318ee708b8e8d99702afc63))
* **primitives:** zero transient key material after use ([2ab744c](https://github.com/non7top/noise-nk/commit/2ab744c385238d581e283f44e7d417a08b055063))
* **primitives:** zero transient key material after use ([2de75c9](https://github.com/non7top/noise-nk/commit/2de75c91be9c8e3107edcb50d2f93ff0c3b52e72))

## [0.2.0](https://github.com/non7top/noise-nk/compare/v0.1.2...v0.2.0) (2026-12-20)


### Features

* **nk:** add Session.close to zero transport keys ([0e49838](https://github.com/non7top/noise-nk/commit/0e49838c7efc4e54182daa69cbfe09cd1668439b))
* **nk:** add Session.close to zero transport keys ([6ec2256](https://github.com/non7top/noise-nk/commit/6ec2256ad3850a445954a1a781b95bbc2b4a6481))


### Bug Fixes

* **handshake:** harden state handling, validation, and verification ([b80e4b7](https://github.com/non7top/noise-nk/commit/b80e4b786cb81ef15cf0bcbc55d976122fe592f6))
* **handshake:** prevent state poisoning and validate keys ([2b762a9](https://github.com/non7top/noise-nk/commit/2b762a96c58dab5eabadd9a5f05cc50dd42d8921))
* **keyid:** return false from matchesKeyId on a bad-length key ([3d42b0e](https://github.com/non7top/noise-nk/commit/3d42b0e9bddc689b29499dc41b2e868770f056b1))
* **keyid:** validate key length and document 60-bit collision bound ([c659ded](https://github.com/non7top/noise-nk/commit/c659dedf4d4eacb3b964daea581131df9b738360))
* **nk:** delete handshake secrets after split ([2651189](https://github.com/non7top/noise-nk/commit/26511892df99f0f79db83af0b92127b50b51bde8))
* **nk:** fail closed after a failed handshake read ([91af934](https://github.com/non7top/noise-nk/commit/91af934772029491a2a2209734599c15cf80b245))

## [0.1.2](https://github.com/non7top/noise-nk/compare/v0.1.1...v0.1.2) (2026-12-20)


### Bug Fixes

* **release:** publish the tarball with a leading ./ ([1e90d3c](https://github.com/non7top/noise-nk/commit/1e90d3c2bf62e060d73cac1541c86df65ac489bb))
* **release:** publish the tarball with a leading ./ so npm does not read it as a git repo ([ebb3124](https://github.com/non7top/noise-nk/commit/ebb3124f0e48c614c4dbf77fec736858c416300e))

## [0.1.1](https://github.com/non7top/noise-nk/compare/v0.1.0...v0.1.1) (2026-12-20)


### Bug Fixes

* **release:** pin cosign-installer to a tag that exists ([883d809](https://github.com/non7top/noise-nk/commit/883d8094187fe5430ea3d9e32a0c3d911aa9778b))
* **release:** pin cosign-installer to a tag that exists ([5cd9d55](https://github.com/non7top/noise-nk/commit/5cd9d558c7dcf6c4f28d41cf1b6b206e720a6a74))

## 0.1.0 (2026-12-20)


### Features

* **handshake:** add the Noise NK handshake and the key id ([cbaa8f5](https://github.com/non7top/noise-nk/commit/cbaa8f534db64251e67026379d32f2b7236683c1))
* **handshake:** add the Noise NK handshake, the key id and the npm release setup ([aede95e](https://github.com/non7top/noise-nk/commit/aede95eebc6183d07d310a29e1b8ad2a99bda935))
