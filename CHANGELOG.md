# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

The changelog starts with version 2.2.2.
Changes to prior versions can be found on the [Github release page](https://github.com/cryptomator/cryptolib/releases).

## [Unreleased](https://github.com/cryptomator/cryptolib/compare/2.4.0...HEAD)

### Added
* Recovery keys as words: `UnlockedVault.serializedRecoveryKey()` encodes the CVF8 masterkey (44 words) or the UVF private recovery key (126 words, PKCS#8 as produced by Cryptomator Hub), `LockedVault.recover(words, csprng)` unlocks with them. The encoding (CRC32-based checksum, 4096-word dictionary, now `common.WordEncoder`) is the one used by Cryptomator and Cryptomator Hub. A vault retains its P-384 recovery key pair for that when created or configured with a `UvfRecoveryKey` that holds the private key.
* Name shortening as a key-less layer that is independent of name encryption: `NameShortener` (`UnlockedVault.nameShortener()`, or `NameShortener.cvf8(threshold)` / `NameShortener.uvf(threshold)` from the threshold alone) maps ciphertext names above the threshold to a `ShortenedVaultNode` (short name, layout, sidecar path and contents) and back (`isShortened`, `isSidecar`, `sidecarFile`, `unshorten`). It performs no I/O; `unshorten` verifies that a sidecar hashes to its entry's name. Cryptomator Vault Format 8 uses `<hash>.c9s` with `name.c9s` inside as before. For the Unified Vault Format this implements the draft of [spec PR #37](https://github.com/encryption-alliance/unified-vault-format/pull/37) (`<hash>.shortened.uvf` next to `<hash>.original.uvf`); the threshold is the optional payload member `nameShorteningThreshold`, set through `UvfUnlockedVault.create(..., nameShorteningThreshold)` (`-1` to disable) and readable as `UvfUnlockedVault.nameShorteningThreshold()`. Conflicting copies created by sync services (`<hash>.shortened (1).uvf`) are repaired by the application while listing a directory, as documented in `NameShortener` and the README; `NameShortener.UVF_SHORTENED_NAME` and `UVF_SIDECAR_NAME` are the patterns to recognize them.
* Vendor-specific metadata of `vault.uvf` (names in reverse domain name notation): `UvfUnlockedVault.vendorPayloadMembers()` (encrypted payload) and `vendorHeaderParams()` (protected header, as allowed by the UVF specification since 2026-11-27) are modifiable maps (`UvfVendorMap`, a `Map<String, Json>` with `putString`, `putNumber` and `putBoolean` for plain values) whose changes are written by the next `serializeConfig()`; `UvfLockedVault.allegedVendorHeaderParams()` reads the header parameters before unlocking. Values are of the new immutable type `Json` (`Json.of(Object)`, `get`, `tryGet`, `asString`, `asInt`, …, modelled after JEP 540). Unknown members and header parameters that are not vendor-specific are carried over when the config is rewritten.

### Removed
* All APIs deprecated in 2.x: `CipherSupplier.for*`, `MacSupplier.withKey`, `MessageDigestSupplier.get`, `MasterkeyFileAccess.readAllegedVaultVersion` and the `vaultVersion` parameter of `persist` (the file always records 999).
* `ObjectPool` and the pooling of `Cipher`/`Mac`/`MessageDigest` instances: `CipherSupplier`, `MacSupplier` and `MessageDigestSupplier` now return fresh JCA objects. On current JDKs instantiation costs well under a microsecond, which is negligible against the work per chunk, and the pool was a contention point under parallel load.
* `P384KeyPair`, `ECKeyPair`, `Pkcs12Helper` and the PKCS#12 exceptions. `X509CertBuilder` stays.
* The public constructor `ReseedingSecureRandom(seeder, csprng, reseedAfter, seedLength)`; use `ReseedingSecureRandom.create(seeder)`.
* The dependency on Guava (`com.google.guava:guava`, together with its `failureaccess` and `listenablefuture` artifacts). Base64 now uses `java.util.Base64`, the base32 directory hashes use BouncyCastle's `Base32`.

### Changed
* **Breaking:** complete redesign of the public API for version 3.0.0 ("all but I/O"). See the `Usage` section of the README.
* `VaultFile.adoptCiphertextSize(ciphertextSize)` adopts the size of a ciphertext that was changed through another handle without re-opening the file.
* Unified Vault Format support (`vault.uvf`). A vault has two recipients: a key encryption key, derived from a password with Argon2id (BouncyCastle; kid `org.cryptomator.password.argon2`, parameters in the recipient header) or supplied by Cryptomator Hub as member key (kid `org.cryptomator.hub.memberkey`), and an EC recovery key (kid `org.cryptomator.recoverykey`). Unlocking, recovery and re-encryption use nimbus' multi-recipient JWE API.
* UVF specification update of 2026-10-20: recipient algorithms, the password recipient's Argon2 parameters and the recovery key's public JWK are committed in the encrypted payload (`recipientDetails`) and verified against the unprotected headers on unlock; public keys no longer appear in headers. Seed ids are derived from the seeds (`kdf(seed, 32, "seedDigest")[0..4]`) and verified. File headers use a per-node-type KDF context (`fileHeader`, `dirHeader`, `symlinkHeader`) and the spec version byte `1`. Seed pinning via `UvfLockedVault.requireSeeds(digests)` / `UvfUnlockedVault.seedDigests()` and `VaultRollbackException`. Replacing a password, member key or recovery key requires `addSeed()` before `serializeConfig()`, which otherwise returns the cached serialization while nothing changed. Decrypted names that are empty, `.`, `..` or contain `/` or NUL are rejected for both formats; UVF ciphertext names must be canonical base64url.
* Decrypted names are validated before they are returned: `VaultDirectory.decryptName` throws `AuthenticationFailedException` for an empty name, `.`, `..`, a name containing `/` or NUL and, for the Unified Vault Format, a name that is not in Unicode Normalization Form C (which could be listed but never looked up, since names are normalized before encryption).
* UVF recipients are value objects: `UvfKeyEncryptionKey.password(pw[, Argon2Params])` / `memberKey(key)` and `UvfRecoveryKey.generate(csprng)` / `of(KeyPair)` / `of(ECPublicKey)`, passed to `UvfUnlockedVault.create(csprng, kek, recoveryKey, nameShorteningThreshold)` or to `setKeyEncryptionKey`/`setRecoveryKey`. A created vault is complete; every setter call is a replacement and requires `addSeed()` before `serializeConfig()`.
* BouncyCastle is no longer shaded into the jar; `org.bouncycastle:bcpkix-jdk18on` is now a regular (transitive) dependency.
* Added `com.nimbusds:nimbus-jose-jwt` as a dependency (vault config handling for `vault.cryptomator` and `vault.uvf`).
* Added `org.jspecify:jspecify` for nullness annotations; the public API is `@NullMarked` (`requires static org.jspecify` in the module descriptor).
* `ReseedingSecureRandom`, from which vaults draw their random values (a UVF vault all of them, including seeds and salts; the generator passed to `create`, `unlock` and `recover` only seeds it), is now a NIST SP 800-90A DRBG with 256 bit security strength instead of SHA1PRNG, whose 160 bit state was below the strength of the keys drawn from it. It takes all its entropy from the given seeder (48 seed bytes when it is created, no longer on first use, and for every reseed after 2^30 bytes), buffers its output so that small requests stay cheap, and is thread-safe without serializing callers. The DRBG is BouncyCastle's Hash_DRBG with SHA-256 on Java 8 and Android. On Java 25 and newer it is the JDK's own (JEP 273) with the mechanism and algorithm the platform is configured for (security property `securerandom.drbg.config`, by default Hash_DRBG with SHA-256, too); a configuration that cannot provide 256 bit strength is refused with an `IllegalStateException` by `ReseedingSecureRandom.create` and hence when a vault is created or unlocked.
* Multi-release jar now has exactly two layers: Java 8 (base) and Java 25 (`module-info`, sealed API roots, JDK-backed DRBG). JDK 25 is required to build.


## [2.4.0](https://github.com/cryptomator/cryptolib/releases/tag/2.4.0) - 2026-10-26

### Added
* Overloaded `MasterkeyFileAccess::changePassphrase` to apply a custom `MasterkeyFileValidator` ([#141](https://github.com/cryptomator/cryptolib/pull/141))

### Changed
* `MasterkeyFileAccess::changePassphrase` now rejects structurally invalid masterkey files with an `IOException` before validating them ([#141](https://github.com/cryptomator/cryptolib/pull/141))


## [2.3.0](https://github.com/cryptomator/cryptolib/releases/tag/2.3.0) - 2026-10-12

### Added
* `MasterkeyFileValidator`: Overloaded `MasterkeyFileAccess::load` to apply custom checks (e.g. scrypt memory limits) to a masterkey file before key derivation ([#134](https://github.com/cryptomator/cryptolib/pull/134))

### Changed
* Masterkey files are now validated against upper scrypt parameter bounds (see `MasterkeyFileValidator.DEFAULT`) when loading them or changing their passphrase ([#133](https://github.com/cryptomator/cryptolib/issues/133))
* Scrypt now throws an `IllegalArgumentException` instead of an `OutOfMemoryError` if there is not enough memory for the given parameters
* Updated dependencies
    - Updated `org.bouncycastle:bcpkix-jdk18on` from 1.83 to 1.86
    - Updated `com.google.code.gson:gson` from 2.13.2 to 2.14.0
    - Updated `com.google.guava:guava` from 33.5.0-jre to 33.7.2-jre
    - Updated `org.slf4j:slf4j-api` from 2.0.17 to 2.0.20


## [2.2.2](https://github.com/cryptomator/cryptolib/releases/tag/2.2.2) - 2026-01-30

### Added
* Changelog file
* Maven wrapper script ([#103](https://github.com/cryptomator/cryptolib/pull/103))
* Locally reproducible builds ([#106](https://github.com/cryptomator/cryptolib/pull/106))

### Changed
* Pin CI actions ([#104](https://github.com/cryptomator/cryptolib/pull/104))
* Updated dependencies
    - Updated `org.bouncycastle:bcpkix-jdk18on` from 1.80 to 1.83
    - Updated `com.google.code.gson:gson` from 2.12.1 to 2.13.2
    - Updated `com.google.guava:guava` from 33.4.0-jre to 33.5.0-jre

