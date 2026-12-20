# Changelog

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
