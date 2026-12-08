package org.cryptomator.cryptolib.common;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.prng.SP800SecureRandom;
import org.bouncycastle.crypto.prng.SP800SecureRandomBuilder;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;

/**
 * A NIST SP 800-90A DRBG with 256 bit security strength that takes all its entropy from a given seeder. Not thread-safe.
 *
 * @implNote This is the implementation for Java 8 and Android: BouncyCastle's Hash_DRBG with SHA-256, which is also the JDK's default. On Java 25 and newer the multi-release jar replaces
 * it with one backed by the JDK's own DRBG ({@code src/main/java25}); keep both in sync.
 */
final class Drbg {

	/**
	 * The largest number of bytes that can be generated at once.
	 */
	static final int MAX_REQUEST = 1 << 12;

	private static final int SECURITY_STRENGTH = 256; // bits
	private static final int SEED_BITS = SECURITY_STRENGTH + SECURITY_STRENGTH / 2; // the entropy input plus what SP 800-90A calls the nonce, which may come from the same source
	private static final byte[] PERSONALIZATION = "org.cryptomator.cryptolib".getBytes(StandardCharsets.US_ASCII);

	private final SP800SecureRandom drbg;

	/**
	 * @param seeder The source of entropy: asked for {@link SecureRandom#generateSeed(int) 48 seed bytes} right away and by every {@link #reseed(byte[])}
	 */
	Drbg(SecureRandom seeder) {
		this.drbg = new SP800SecureRandomBuilder(seeder, false) // asks the seeder for seed bytes, not for random bytes
				.setSecurityStrength(SECURITY_STRENGTH) //
				.setEntropyBitsRequired(SEED_BITS) //
				.setPersonalizationString(PERSONALIZATION) //
				.buildHash(new SHA256Digest(), null, false);
		drbg.nextBytes(new byte[0]); // BouncyCastle seeds on first use, which shall be now
	}

	/**
	 * @param bytes The array to fill with random bytes, at most {@link #MAX_REQUEST} long
	 */
	void generate(byte[] bytes) {
		drbg.nextBytes(bytes);
	}

	/**
	 * Reseeds the generator with fresh entropy from the seeder.
	 *
	 * @param additionalInput Further input to mix in, or {@code null}
	 */
	void reseed(byte[] additionalInput) {
		drbg.reseed(additionalInput);
	}

	@Override
	public String toString() {
		return drbg.getAlgorithm();
	}

}
